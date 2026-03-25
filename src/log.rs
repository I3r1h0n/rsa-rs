macro_rules! error {
    ($($arg:tt)*) => {{
        println!("[error] {}", format!($($arg)*))
    }};
}

macro_rules! info {
    ($($arg:tt)*) => {{
        println!("[info] {}", format!($($arg)*))
    }};
}
