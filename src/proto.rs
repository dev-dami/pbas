//! The control protocol between holders and a sandbox's init.
//!
//! One `SOCK_SEQPACKET` message per request or reply. The first byte is the
//! op. Each channel has a mode: the owner channel can do everything, an
//! exclusive loan can run and observe, a shared loan can only observe.

// Requests.
pub const PING: u8 = b'P';
pub const STATS: u8 = b'S';
/// `E` + argv joined by NUL; fds: stdin, stdout, stderr.
pub const EXEC: u8 = b'E';
/// `L` + mode; fds: the init's end of a new channel. Owner only.
pub const LEND: u8 = b'L';
/// `V` + slot. Owner only.
pub const REVOKE: u8 = b'V';

// Replies.
/// Init is up: the first message on the owner channel.
pub const READY: u8 = b'O';
/// `R` + pid (i32 LE): the command started.
pub const STARTED: u8 = b'R';
/// `X` + wait status (i32 LE): the command ended.
pub const EXITED: u8 = b'X';
/// `!` + errno (i32 LE).
pub const ERR: u8 = b'!';

// Channel modes.
pub const MODE_OWNER: u8 = b'o';
pub const MODE_EXCLUSIVE: u8 = b'x';
pub const MODE_SHARED: u8 = b's';

/// Largest message, request or reply.
pub const MAX_MSG: usize = 64 * 1024;
/// Most channels one init serves: the owner plus loans.
pub const MAX_SLOTS: usize = 16;

pub fn i32_le(b: &[u8]) -> i32 {
    if b.len() < 4 {
        return 0;
    }
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
