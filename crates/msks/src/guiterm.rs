//! The GUI's terminal (feature `gui`): a child on a pseudo-terminal, its
//! screen kept by `alacritty_terminal` and drawn on an iced canvas (tiny-skia,
//! no wgpu). The GUI runs `msks ssh <workspace>` in it, like the Python GUI's
//! terminal tab. One cell is one glyph at a fixed advance, so the grid lines up
//! whatever the font's own metrics are.

use alacritty_terminal::event::{Event, EventListener, Notify, WindowSize};
use alacritty_terminal::event_loop::{EventLoop, EventLoopSender, Msg as LoopMsg, Notifier};
use alacritty_terminal::sync::FairMutex;
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::color::Colors;
use alacritty_terminal::term::test::TermSize;
use alacritty_terminal::term::{Config, Term, TermMode};
use alacritty_terminal::tty;
use alacritty_terminal::vte::ansi::{Color as AnsiColor, NamedColor, Rgb};
use iced::futures::channel::mpsc;
use iced::keyboard::{Key, Modifiers, key::Named};
use iced::widget::canvas::{self, Cache, Geometry, Text};
use iced::{Color, Font, Pixels, Point, Rectangle, Renderer, Size, Theme, mouse};
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;

/// Font size and the cell it gets: a monospace advance is about 0.6 em.
const FONT_SIZE: f32 = 14.0;
const CELL_W: f32 = 8.4;
const CELL_H: f32 = 18.0;

/// The default foreground and background (a dark terminal).
const FG: Rgb = Rgb {
    r: 0xd4,
    g: 0xd4,
    b: 0xd4,
};
const BG: Rgb = Rgb {
    r: 0x1e,
    g: 0x1e,
    b: 0x1e,
};

/// What the terminal tells the window.
#[derive(Debug, Clone, PartialEq)]
pub enum TermEv {
    /// New content: redraw.
    Wakeup,
    /// The terminal answers the program (device attributes and the like).
    Write(String),
    Title(String),
    /// The child ended.
    Exit,
}

#[derive(Clone)]
struct Proxy(mpsc::UnboundedSender<TermEv>);

impl EventListener for Proxy {
    fn send_event(&self, e: Event) {
        let ev = match e {
            Event::Wakeup => TermEv::Wakeup,
            Event::PtyWrite(s) => TermEv::Write(s),
            Event::Title(t) => TermEv::Title(t),
            Event::Exit | Event::ChildExit(_) => TermEv::Exit,
            _ => return,
        };
        let _ = self.0.unbounded_send(ev);
    }
}

/// A running terminal: the screen, the way in, and the drawing cache.
pub struct Session {
    term: Arc<FairMutex<Term<Proxy>>>,
    tx: EventLoopSender,
    /// The grid size the child was last told (columns, lines).
    size: Cell<(u16, u16)>,
    cache: Cache,
    pub exited: bool,
    pub title: String,
}

impl Session {
    /// Start `argv` on a new pty with a `cols`×`lines` screen. The receiver
    /// carries the terminal's events for as long as the child runs.
    pub fn spawn(
        argv: &[String],
        cols: u16,
        lines: u16,
    ) -> std::io::Result<(Session, mpsc::UnboundedReceiver<TermEv>)> {
        let (etx, erx) = mpsc::unbounded();
        let proxy = Proxy(etx);
        let env = HashMap::from([
            ("TERM".to_string(), "xterm-256color".to_string()),
            ("COLORTERM".to_string(), "truecolor".to_string()),
        ]);
        let opts = tty::Options {
            shell: Some(tty::Shell::new(argv[0].clone(), argv[1..].to_vec())),
            working_directory: None,
            drain_on_exit: true,
            env,
        };
        let pty = tty::new(&opts, window_size(cols, lines), 0)?;
        let term = Term::new(
            Config::default(),
            &TermSize::new(cols as usize, lines as usize),
            proxy.clone(),
        );
        let term = Arc::new(FairMutex::new(term));
        let lp = EventLoop::new(term.clone(), proxy, pty, true, false)?;
        let tx = lp.channel();
        lp.spawn();
        Ok((
            Session {
                term,
                tx,
                size: Cell::new((cols, lines)),
                cache: Cache::new(),
                exited: false,
                title: String::new(),
            },
            erx,
        ))
    }

    /// Bytes for the child (keys, paste, the terminal's answers).
    pub fn write(&self, bytes: impl Into<Cow<'static, [u8]>>) {
        if !self.exited {
            Notifier(self.tx.clone()).notify(bytes);
        }
    }

    /// Take a terminal event (any of them may change the screen).
    pub fn on_event(&mut self, ev: TermEv) {
        match ev {
            TermEv::Wakeup => {}
            TermEv::Write(s) => self.write(s.into_bytes()),
            TermEv::Title(t) => self.title = t,
            TermEv::Exit => self.exited = true,
        }
        self.cache.clear();
    }

    pub fn app_cursor(&self) -> bool {
        self.term.lock().mode().contains(TermMode::APP_CURSOR)
    }

    pub fn bracketed_paste(&self) -> bool {
        self.term.lock().mode().contains(TermMode::BRACKETED_PASTE)
    }

    /// The visible screen as text, one line per row (trailing blanks cut).
    #[cfg(test)]
    pub fn screen_text(&self) -> String {
        use alacritty_terminal::grid::Dimensions;
        let term = self.term.lock();
        let (cols, lines) = (term.columns(), term.screen_lines());
        let mut rows = vec![vec![' '; cols]; lines];
        let content = term.renderable_content();
        let off = content.display_offset as i32;
        for c in content.display_iter {
            let r = c.point.line.0 + off;
            if (0..lines as i32).contains(&r) && c.point.column.0 < cols {
                rows[r as usize][c.point.column.0] = c.cell.c;
            }
        }
        rows.iter()
            .map(|r| r.iter().collect::<String>().trim_end().to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Fit the grid to `area`, telling the terminal and the child when the
    /// number of cells changed. Called from `draw`, which is where the
    /// canvas learns its size.
    fn fit(&self, area: Size) {
        let cols = ((area.width / CELL_W).floor() as u16).max(2);
        let lines = ((area.height / CELL_H).floor() as u16).max(1);
        if self.size.get() == (cols, lines) {
            return;
        }
        self.size.set((cols, lines));
        self.term
            .lock()
            .resize(TermSize::new(cols as usize, lines as usize));
        let _ = self.tx.send(LoopMsg::Resize(window_size(cols, lines)));
        self.cache.clear();
    }

    /// The canvas showing this terminal.
    pub fn view(&self) -> canvas::Canvas<&Session, crate::gui::Msg> {
        canvas::Canvas::new(self)
            .width(iced::Length::Fill)
            .height(iced::Length::Fill)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // The loop drops the pty, which hangs up on the child.
        let _ = self.tx.send(LoopMsg::Shutdown);
    }
}

fn window_size(cols: u16, lines: u16) -> WindowSize {
    WindowSize {
        num_lines: lines,
        num_cols: cols,
        cell_width: CELL_W as u16,
        cell_height: CELL_H as u16,
    }
}

/// The xterm 256-colour palette entry `i` (0–15 the ANSI colours, then the
/// 6×6×6 cube, then the greys).
pub fn palette(i: usize) -> Rgb {
    const ANSI: [(u8, u8, u8); 16] = [
        (0x00, 0x00, 0x00),
        (0xcd, 0x31, 0x31),
        (0x0d, 0xbc, 0x79),
        (0xe5, 0xe5, 0x10),
        (0x24, 0x72, 0xc8),
        (0xbc, 0x3f, 0xbc),
        (0x11, 0xa8, 0xcd),
        (0xe5, 0xe5, 0xe5),
        (0x66, 0x66, 0x66),
        (0xf1, 0x4c, 0x4c),
        (0x23, 0xd1, 0x8b),
        (0xf5, 0xf5, 0x43),
        (0x3b, 0x8e, 0xea),
        (0xd6, 0x70, 0xd6),
        (0x29, 0xb8, 0xdb),
        (0xff, 0xff, 0xff),
    ];
    match i {
        0..16 => {
            let (r, g, b) = ANSI[i];
            Rgb { r, g, b }
        }
        16..232 => {
            let i = i - 16;
            let v = |n: usize| if n == 0 { 0 } else { (55 + n * 40) as u8 };
            Rgb {
                r: v(i / 36),
                g: v(i / 6 % 6),
                b: v(i % 6),
            }
        }
        _ => {
            let g = (8 + (i.min(255) - 232) * 10) as u8;
            Rgb { r: g, g, b: g }
        }
    }
}

/// A cell colour as RGB: the program's own palette changes (OSC 4) win over
/// the defaults.
fn rgb(c: AnsiColor, colors: &Colors) -> Rgb {
    match c {
        AnsiColor::Spec(rgb) => rgb,
        AnsiColor::Indexed(i) => colors[i as usize].unwrap_or_else(|| palette(i as usize)),
        AnsiColor::Named(n) => colors[n].unwrap_or_else(|| match n {
            NamedColor::Foreground | NamedColor::BrightForeground => FG,
            NamedColor::Background => BG,
            NamedColor::DimForeground => Rgb {
                r: 0x9a,
                g: 0x9a,
                b: 0x9a,
            },
            NamedColor::Cursor => FG,
            n if (n as usize) < 16 => palette(n as usize),
            // The dim ANSI colours: their bright index's half.
            n => {
                let Rgb { r, g, b } = palette((n as usize).saturating_sub(259) % 8);
                Rgb {
                    r: r / 2,
                    g: g / 2,
                    b: b / 2,
                }
            }
        }),
    }
}

fn color(c: Rgb) -> Color {
    Color::from_rgb8(c.r, c.g, c.b)
}

impl canvas::Program<crate::gui::Msg> for Session {
    type State = ();

    fn draw(
        &self,
        _state: &(),
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        self.fit(bounds.size());
        let geo = self.cache.draw(renderer, bounds.size(), |frame| {
            frame.fill_rectangle(Point::ORIGIN, bounds.size(), color(BG));
            let term = self.term.lock();
            let content = term.renderable_content();
            let off = content.display_offset as i32;
            let show_cursor = content.mode.contains(TermMode::SHOW_CURSOR) && !self.exited;
            let cur = content.cursor.point;
            for c in content.display_iter {
                let flags = c.cell.flags;
                if flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                let row = c.point.line.0 + off;
                let at = Point::new(c.point.column.0 as f32 * CELL_W, row as f32 * CELL_H);
                let mut fg = rgb(c.cell.fg, content.colors);
                let mut bg = rgb(c.cell.bg, content.colors);
                if flags.contains(Flags::INVERSE) {
                    std::mem::swap(&mut fg, &mut bg);
                }
                let on_cursor = show_cursor && c.point == cur;
                if on_cursor {
                    std::mem::swap(&mut fg, &mut bg);
                    if fg == bg {
                        (fg, bg) = (BG, FG);
                    }
                }
                let wide = if flags.contains(Flags::WIDE_CHAR) {
                    2.0
                } else {
                    1.0
                };
                if bg != BG {
                    frame.fill_rectangle(at, Size::new(CELL_W * wide, CELL_H), color(bg));
                }
                if c.cell.c != ' ' && !flags.contains(Flags::HIDDEN) {
                    frame.fill_text(Text {
                        content: c.cell.c.to_string(),
                        position: at,
                        color: color(fg),
                        size: Pixels(FONT_SIZE),
                        font: Font {
                            weight: if flags.contains(Flags::BOLD) {
                                iced::font::Weight::Bold
                            } else {
                                iced::font::Weight::Normal
                            },
                            ..Font::MONOSPACE
                        },
                        line_height: iced::widget::text::LineHeight::Absolute(Pixels(CELL_H)),
                        ..Text::default()
                    });
                }
                if flags.intersects(Flags::ALL_UNDERLINES) {
                    frame.fill_rectangle(
                        Point::new(at.x, at.y + CELL_H - 2.0),
                        Size::new(CELL_W * wide, 1.0),
                        color(fg),
                    );
                }
            }
        });
        vec![geo]
    }
}

/// The bytes a key press sends to the child, or `None` for keys the
/// terminal does not take. `app_cursor`: the program asked for the
/// application cursor keys (vim, less).
pub fn key_bytes(
    key: &Key,
    mods: Modifiers,
    text: Option<&str>,
    app_cursor: bool,
) -> Option<Vec<u8>> {
    let s = |b: &str| Some(b.as_bytes().to_vec());
    if let Key::Named(n) = key {
        let arrow = |c: char| {
            if app_cursor {
                s(&format!("\x1bO{c}"))
            } else {
                s(&format!("\x1b[{c}"))
            }
        };
        return match n {
            Named::Enter => s("\r"),
            Named::Backspace => s("\x7f"),
            Named::Tab if mods.shift() => s("\x1b[Z"),
            Named::Tab => s("\t"),
            Named::Escape => s("\x1b"),
            Named::ArrowUp => arrow('A'),
            Named::ArrowDown => arrow('B'),
            Named::ArrowRight => arrow('C'),
            Named::ArrowLeft => arrow('D'),
            Named::Home => s("\x1b[H"),
            Named::End => s("\x1b[F"),
            Named::PageUp => s("\x1b[5~"),
            Named::PageDown => s("\x1b[6~"),
            Named::Delete => s("\x1b[3~"),
            Named::Insert => s("\x1b[2~"),
            Named::F1 => s("\x1bOP"),
            Named::F2 => s("\x1bOQ"),
            Named::F3 => s("\x1bOR"),
            Named::F4 => s("\x1bOS"),
            Named::F5 => s("\x1b[15~"),
            Named::F6 => s("\x1b[17~"),
            Named::F7 => s("\x1b[18~"),
            Named::F8 => s("\x1b[19~"),
            Named::F9 => s("\x1b[20~"),
            Named::F10 => s("\x1b[21~"),
            Named::F11 => s("\x1b[23~"),
            Named::F12 => s("\x1b[24~"),
            Named::Space if mods.control() => Some(vec![0]),
            Named::Space if mods.alt() => s("\x1b "),
            Named::Space => s(" "),
            _ => None,
        };
    }
    if let Key::Character(c) = key
        && mods.control()
        && !mods.alt()
    {
        let ch = c.chars().next()?.to_ascii_lowercase();
        return match ch {
            'a'..='z' => Some(vec![ch as u8 - b'a' + 1]),
            '@' | '2' => Some(vec![0]),
            '[' | '3' => Some(vec![0x1b]),
            '\\' | '4' => Some(vec![0x1c]),
            ']' | '5' => Some(vec![0x1d]),
            '^' | '6' => Some(vec![0x1e]),
            '_' | '7' | '-' => Some(vec![0x1f]),
            _ => None,
        };
    }
    let t = text.filter(|t| !t.is_empty() && !t.chars().any(char::is_control))?;
    if mods.alt() {
        let mut b = vec![0x1b];
        b.extend_from_slice(t.as_bytes());
        return Some(b);
    }
    s(t)
}

/// A paste as the child should get it: line ends as CR, wrapped in the
/// bracketed-paste marks when the program asked for them.
pub fn paste_bytes(text: &str, bracketed: bool) -> Vec<u8> {
    let body = text.replace("\r\n", "\r").replace('\n', "\r");
    if bracketed {
        format!("\x1b[200~{body}\x1b[201~").into_bytes()
    } else {
        body.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn keys_become_bytes() {
        let none = Modifiers::empty();
        let ch = |c: &str| Key::Character(c.into());
        assert_eq!(
            key_bytes(&ch("a"), none, Some("a"), false),
            Some(b"a".to_vec())
        );
        assert_eq!(
            key_bytes(&ch("c"), Modifiers::CTRL, None, false),
            Some(vec![3])
        );
        assert_eq!(
            key_bytes(&ch("x"), Modifiers::ALT, Some("x"), false),
            Some(b"\x1bx".to_vec())
        );
        let named = |n| Key::Named(n);
        assert_eq!(
            key_bytes(&named(Named::Enter), none, Some("\r"), false),
            Some(b"\r".to_vec())
        );
        assert_eq!(
            key_bytes(&named(Named::ArrowUp), none, None, false),
            Some(b"\x1b[A".to_vec())
        );
        assert_eq!(
            key_bytes(&named(Named::ArrowUp), none, None, true),
            Some(b"\x1bOA".to_vec())
        );
        assert_eq!(
            key_bytes(&named(Named::Tab), Modifiers::SHIFT, None, false),
            Some(b"\x1b[Z".to_vec())
        );
        assert_eq!(
            key_bytes(&named(Named::Shift), Modifiers::SHIFT, None, false),
            None
        );
        assert_eq!(
            key_bytes(&ch("é"), none, Some("é"), false),
            Some("é".as_bytes().to_vec())
        );
    }

    #[test]
    fn paste_uses_cr_and_brackets_when_asked() {
        assert_eq!(paste_bytes("a\nb", false), b"a\rb".to_vec());
        assert_eq!(
            paste_bytes("a\r\nb", true),
            b"\x1b[200~a\rb\x1b[201~".to_vec()
        );
    }

    #[test]
    fn palette_has_the_cube_and_greys() {
        assert_eq!(palette(16), Rgb { r: 0, g: 0, b: 0 });
        assert_eq!(
            palette(231),
            Rgb {
                r: 255,
                g: 255,
                b: 255
            }
        );
        assert_eq!(palette(196), Rgb { r: 255, g: 0, b: 0 });
        assert_eq!(palette(232), Rgb { r: 8, g: 8, b: 8 });
        assert_eq!(
            palette(255),
            Rgb {
                r: 238,
                g: 238,
                b: 238
            }
        );
    }

    /// Run the session's events until `done` holds on the screen, or fail.
    fn wait_for(
        s: &mut Session,
        rx: &mut mpsc::UnboundedReceiver<TermEv>,
        done: impl Fn(&str) -> bool,
    ) {
        let end = Instant::now() + Duration::from_secs(5);
        while !done(&s.screen_text()) {
            assert!(Instant::now() < end, "screen:\n{}", s.screen_text());
            match rx.try_recv() {
                Ok(ev) => s.on_event(ev),
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    #[test]
    fn a_child_on_the_pty_shows_output_and_takes_input() {
        let argv: Vec<String> = [
            "sh",
            "-c",
            "printf 'hello\\n'; stty -echo; read l; printf 'got:%s\\n' \"$l\"",
        ]
        .map(String::from)
        .to_vec();
        let (mut s, mut rx) = Session::spawn(&argv, 40, 10).unwrap();
        wait_for(&mut s, &mut rx, |t| t.contains("hello"));
        s.write(b"abc\r".to_vec());
        wait_for(&mut s, &mut rx, |t| t.contains("got:abc"));
        // The child ends after its reply: the session says so.
        let end = Instant::now() + Duration::from_secs(5);
        while !s.exited {
            assert!(Instant::now() < end, "no exit");
            match rx.try_recv() {
                Ok(ev) => s.on_event(ev),
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    #[test]
    fn the_child_sees_the_grid_size_and_term() {
        let argv: Vec<String> = [
            "sh",
            "-c",
            "printf '%s %s\\n' \"$(stty size)\" \"$TERM\"; sleep 5",
        ]
        .map(String::from)
        .to_vec();
        let (mut s, mut rx) = Session::spawn(&argv, 33, 7).unwrap();
        wait_for(&mut s, &mut rx, |t| t.contains("7 33 xterm-256color"));
    }
}
