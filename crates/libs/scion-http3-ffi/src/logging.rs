// Copyright 2026 Anapaya Systems
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Diagnostic logs of the Rust library, handed to a sink that the foreign side implements.

use std::{io, sync::Arc};

use tracing::{Level, Metadata};
use tracing_subscriber::{EnvFilter, fmt::MakeWriter};

/// Receives the log lines of the Rust library.
///
/// The foreign side implements it and writes each line to the log of its platform, for example
/// logcat on Android. Rust calls it from its own threads, so an implementation must be thread-safe.
///
/// [`log`](LogSink::log) must not throw. UniFFI turns an exception there into a panic in the Rust
/// thread that logged.
#[uniffi::export(with_foreign)]
pub trait LogSink: Send + Sync {
    /// Takes one event, formatted as the target, the spans, the message and the fields.
    ///
    /// `line` has no time, no level and no trailing newline. The platform log adds the time, and
    /// `level` gives the level.
    fn log(&self, level: LogLevel, line: String);
}

/// The level of a log line, as `tracing` sets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum LogLevel {
    /// [`Level::TRACE`].
    Trace,
    /// [`Level::DEBUG`].
    Debug,
    /// [`Level::INFO`].
    Info,
    /// [`Level::WARN`].
    Warn,
    /// [`Level::ERROR`].
    Error,
}

impl From<Level> for LogLevel {
    fn from(level: Level) -> Self {
        match level {
            Level::TRACE => Self::Trace,
            Level::DEBUG => Self::Debug,
            Level::INFO => Self::Info,
            Level::WARN => Self::Warn,
            Level::ERROR => Self::Error,
        }
    }
}

/// Sends the logs of the Rust library to `sink`.
///
/// `filter` has the syntax of `RUST_LOG`, for example `info,snap_tun=debug`. The call sets the
/// global `tracing` subscriber of the process. It returns `false` if the filter is not valid or if
/// the process already has a global subscriber.
///
/// Each line is a call into the foreign runtime, which costs more than a native log call. Use a
/// filter that keeps the number of lines small.
#[uniffi::export]
pub fn init_logging(filter: String, sink: Arc<dyn LogSink>) -> bool {
    let Ok(filter) = EnvFilter::try_new(filter) else {
        return false;
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .without_time()
        .with_level(false)
        .with_writer(SinkWriter { sink })
        .try_init()
        .is_ok()
}

/// Makes one [`SinkLine`] for each event.
struct SinkWriter {
    sink: Arc<dyn LogSink>,
}

impl<'a> MakeWriter<'a> for SinkWriter {
    type Writer = SinkLine<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        SinkLine::new(self.sink.as_ref(), LogLevel::Info)
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        SinkLine::new(self.sink.as_ref(), LogLevel::from(*meta.level()))
    }
}

/// Collects one formatted event and hands it to the sink when it is dropped.
struct SinkLine<'a> {
    sink: &'a dyn LogSink,
    level: LogLevel,
    text: Vec<u8>,
}

impl<'a> SinkLine<'a> {
    fn new(sink: &'a dyn LogSink, level: LogLevel) -> Self {
        Self {
            sink,
            level,
            text: Vec::new(),
        }
    }
}

impl io::Write for SinkLine<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.text.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for SinkLine<'_> {
    fn drop(&mut self) {
        let text = String::from_utf8_lossy(&self.text);
        let line = text.trim_end_matches('\n').to_owned();
        self.sink.log(self.level, line);
    }
}
