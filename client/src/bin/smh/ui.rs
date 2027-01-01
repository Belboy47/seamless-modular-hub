use std::io::{self, IsTerminal, Write};

const RULE_WIDTH: usize = 62;

pub struct Ui {
    pub color: bool,
    pub is_tty: bool,
}

impl Ui {
    pub fn init() -> Self {
        let is_tty = io::stdin().is_terminal() && io::stdout().is_terminal();
        let color = is_tty && enable_ansi_stdout();
        Self { color, is_tty }
    }

    pub fn c(&self, text: &str, code: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn rule(&self) -> String {
        format!(" {}", self.c(&"═".repeat(RULE_WIDTH), "90"))
    }

    pub fn section(&self, title: &str) {
        println!("\n {}\n{}\n", self.c(&title.to_uppercase(), "1;96"), self.rule());
    }

    pub fn logo(&self, version: &str) {
        let art = [
            "  ____  __  __ _   _ ",
            " / ___||  \\/  | | | |",
            " \\___ \\| |\\/| | |_| |",
            "  ___) | |  | |  _  |",
            " |____/|_|  |_|_| |_|",
        ]
        .join("\n");
        let platform = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);
        println!("{}", self.c(&art, "1;96"));
        println!(
            " {}",
            self.c(&format!("SMH v{version} — Seamless Modular Hub ({platform})"), "90")
        );
        println!("{}", self.rule());
    }

    pub fn kv(&self, key: &str, val: &str) {
        println!("   {} {}", self.c(&format!("{key:<16}"), "90"), val);
    }

    pub fn opt(&self, key: &str, title: &str, desc: &str) {
        let n = self.c(&format!("{key:>2})"), "1;96");
        let t = self.c(&format!("{title:<24}"), "1;97");
        if desc.is_empty() {
            println!(" {n} {}", self.c(title, "1;97"));
        } else {
            println!(" {n} {t} {}", self.c(desc, "90"));
        }
    }

    pub fn ok(&self, msg: &str) {
        println!(" {} {msg}", self.c("[OK]", "1;92"));
    }

    pub fn warn(&self, msg: &str) {
        println!(" {}  {msg}", self.c("[!]", "1;93"));
    }

    pub fn err(&self, msg: &str) {
        println!(" {}  {}", self.c("[X]", "1;91"), self.c(msg, "91"));
    }

    pub fn info(&self, msg: &str) {
        println!(" {}  {msg}", self.c("[*]", "90"));
    }

    pub fn clear(&self) {
        if self.is_tty {
            print!("\x1b[2J\x1b[H");
            let _ = io::stdout().flush();
        }
    }

    #[allow(dead_code)]
    pub fn ask_line(&self, prompt: &str) -> io::Result<Option<String>> {
        print!(" {} ", self.c(prompt, "1;97"));
        io::stdout().flush()?;
        let mut buf = String::new();
        let n = io::stdin().read_line(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(buf.trim_end_matches(&['\r', '\n'][..]).to_string()))
    }

    pub fn ask_with_default(&self, label: &str, current: &str) -> io::Result<Option<String>> {
        let hint = if current.is_empty() {
            "(empty)".to_string()
        } else {
            current.to_string()
        };
        print!(
            " {} {}: ",
            self.c(label, "1;97"),
            self.c(&format!("[{hint}]"), "90")
        );
        io::stdout().flush()?;
        let mut buf = String::new();
        let n = io::stdin().read_line(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = buf.trim().to_string();
        if trimmed.is_empty() {
            Ok(Some(current.to_string()))
        } else if trimmed == "-" {
            Ok(Some(String::new()))
        } else {
            Ok(Some(trimmed))
        }
    }

    pub fn ask_optional(&self, label: &str, current: &str) -> io::Result<Option<String>> {
        let hint = if current.is_empty() {
            "Enter = back".to_string()
        } else {
            format!("{current}; Enter = back")
        };
        print!(
            " {} {}: ",
            self.c(label, "1;97"),
            self.c(&format!("[{hint}]"), "90")
        );
        io::stdout().flush()?;
        let mut buf = String::new();
        let n = io::stdin().read_line(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = buf.trim().to_string();
        if trimmed.is_empty() {
            Ok(None)
        } else if trimmed == "-" {
            Ok(Some(String::new()))
        } else {
            Ok(Some(trimmed))
        }
    }

    pub fn read_key(&self, label: &str) -> io::Result<Option<char>> {
        self.read_key_with_hint(label, "press key")
    }

    pub fn read_key_with_hint(&self, label: &str, hint: &str) -> io::Result<Option<char>> {
        print!(
            " {} {}: ",
            self.c(label, "1;97"),
            self.c(&format!("({hint})"), "90")
        );
        io::stdout().flush()?;

        if self.is_tty {
            if let Some(ch) = read_single_key_tty() {
                println!();
                return Ok(Some(ch));
            }
        }

        let mut buf = String::new();
        let n = io::stdin().read_line(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        Ok(buf.trim().chars().next().or(Some('\n')))
    }

    pub fn pause(&self) {
        if !self.is_tty {
            return;
        }
        print!("\n {}", self.c("Press any key to continue...", "90"));
        let _ = io::stdout().flush();
        let _ = read_single_key_tty();
        println!();
    }
}

#[cfg(windows)]
fn enable_ansi_stdout() -> bool {
    use std::ffi::c_void;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(std_handle: u32) -> *mut c_void;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
    }

    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h.is_null() {
            return false;
        }
        let mut mode: u32 = 0;
        if GetConsoleMode(h, &mut mode) == 0 {
            return false;
        }
        if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 {
            return true;
        }
        SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_ansi_stdout() -> bool {
    std::env::var_os("NO_COLOR").is_none()
}

#[cfg(windows)]
fn read_single_key_tty() -> Option<char> {
    use std::ffi::c_void;
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const ENABLE_LINE_INPUT: u32 = 0x0002;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(std_handle: u32) -> *mut c_void;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
        fn ReadConsoleW(
            handle: *mut c_void,
            buffer: *mut u16,
            chars_to_read: u32,
            chars_read: *mut u32,
            input_control: *mut c_void,
        ) -> i32;
    }

    unsafe {
        let h = GetStdHandle(STD_INPUT_HANDLE);
        if h.is_null() {
            return None;
        }
        let mut old_mode: u32 = 0;
        if GetConsoleMode(h, &mut old_mode) == 0 {
            return None;
        }
        let raw_mode = old_mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT);
        let _ = SetConsoleMode(h, raw_mode);
        let mut ch: u16 = 0;
        let mut read: u32 = 0;
        let ok = ReadConsoleW(h, &mut ch, 1, &mut read, std::ptr::null_mut());
        let _ = SetConsoleMode(h, old_mode);
        if ok == 0 || read == 0 {
            return None;
        }
        char::from_u32(ch as u32)
    }
}

#[cfg(not(windows))]
fn read_single_key_tty() -> Option<char> {
    None
}