//! Command-line front end for selector derivation.

mod keccak;
mod selector;

use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::PathBuf;
use std::process::ExitCode;

use selector::{format_line, selector};

enum Source {
    Stdin,
    File(PathBuf),
}

fn parse_args(args: &[String]) -> Result<(Option<Source>, Vec<String>), String> {
    let mut source = None;
    let mut inline = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--from" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| String::from("--from requires a path"))?;
                source = Some(if value == "-" {
                    Source::Stdin
                } else {
                    Source::File(PathBuf::from(value))
                });
                index += 2;
            }
            "-" => {
                source = Some(Source::Stdin);
                index += 1;
            }
            other => {
                inline.push(String::from(other));
                index += 1;
            }
        }
    }
    Ok((source, inline))
}

fn open(source: Source) -> io::Result<Box<dyn BufRead>> {
    match source {
        Source::Stdin => Ok(Box::new(BufReader::new(io::stdin()))),
        Source::File(path) => {
            let file = File::open(&path)?;
            Ok(Box::new(BufReader::new(file)))
        }
    }
}

fn emit(signature: &str) -> bool {
    match selector(signature) {
        Some(bytes) => {
            println!("{}", format_line(&bytes, signature));
            true
        }
        None => {
            eprintln!("invalid signature: {signature}");
            false
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let (source, inline) = match parse_args(&args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };

    let mut clean = true;
    for signature in &inline {
        clean &= emit(signature);
    }

    if source.is_some() || inline.is_empty() {
        let reader = match open(source.unwrap_or(Source::Stdin)) {
            Ok(reader) => reader,
            Err(error) => {
                eprintln!("cannot read input: {error}");
                return ExitCode::from(2);
            }
        };
        for line in reader.lines() {
            match line {
                Ok(text) => {
                    let trimmed = text.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    clean &= emit(trimmed);
                }
                Err(error) => {
                    eprintln!("read error: {error}");
                    return ExitCode::from(2);
                }
            }
        }
    }

    if clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
