use std::collections::HashSet;
use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::ExitCode;

fn valid_timestamp(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() != 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b' ' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let digits: Vec<u8> = b
        .iter()
        .enumerate()
        .filter(|(i, _)| !matches!(i, 4 | 7 | 10 | 13 | 16))
        .map(|(_, c)| *c)
        .collect();
    if digits.len() != 14 || !digits.iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let num = |start: usize, end: usize| -> u32 {
        ts[start..end].parse::<u32>().unwrap_or(999)
    };
    let month = num(5, 7);
    let day = num(8, 10);
    let hour = num(11, 13);
    let minute = num(14, 16);
    let second = num(17, 19);
    (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        let _ = writeln!(io::stderr(), "usage: phantom_logscan <log_path> <cutoff YYYY-MM-DD HH:MM:SS>");
        return ExitCode::from(2);
    }
    let log_path = &args[1];
    let cutoff = &args[2];

    let mut stdin = String::new();
    if io::stdin().read_to_string(&mut stdin).is_err() {
        let _ = writeln!(io::stderr(), "could not read IOC list from stdin");
        return ExitCode::from(2);
    }
    let iocs: HashSet<String> = stdin
        .lines()
        .map(|line| line.trim().to_ascii_lowercase())
        .filter(|line| !line.is_empty())
        .collect();

    let file = match File::open(log_path) {
        Ok(file) => file,
        Err(e) => {
            let _ = writeln!(io::stderr(), "could not open log: {e}");
            return ExitCode::from(1);
        }
    };

    let mut checked: HashSet<(bool, String)> = HashSet::new();
    let mut out = String::from("[");
    let mut first = true;

    for line in BufReader::new(file).lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => continue,
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let timestamp = format!("{} {}", parts[0], parts[1]);
        if !valid_timestamp(&timestamp) || timestamp.as_str() < cutoff {
            continue;
        }
        let action = parts[2].to_ascii_uppercase();
        if action != "ALLOW" && action != "DROP" {
            continue;
        }
        let src = parts[4].to_ascii_lowercase();
        let dst = parts[5].to_ascii_lowercase();

        for (outbound, ip) in [(true, dst.as_str()), (false, src.as_str())] {
            if !iocs.contains(ip) {
                continue;
            }
            if !checked.insert((outbound, ip.to_string())) {
                continue;
            }
            if !first {
                out.push(',');
            }
            first = false;
            let direction = if outbound { "outbound" } else { "inbound" };
            out.push_str(&format!(
                "{{\"ioc\":\"{}\",\"direction\":\"{}\",\"action\":\"{}\",\"time\":\"{}\"}}",
                json_escape(ip),
                direction,
                json_escape(&action),
                json_escape(&timestamp)
            ));
        }
    }

    out.push(']');
    println!("{out}");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::valid_timestamp;

    #[test]
    fn accepts_valid_timestamp() {
        assert!(valid_timestamp("2026-12-16 03:04:05"));
        assert!(valid_timestamp("2024-02-29 23:59:59"));
    }

    #[test]
    fn rejects_bad_timestamp() {
        assert!(!valid_timestamp("NOT-A-DATE NOT-A-TIME"));
        assert!(!valid_timestamp("2026-13-01 00:00:00"));
        assert!(!valid_timestamp("2026-01-01 24:00:00"));
    }
}
