//! What a sandbox may have, and a server for all of them together (contract sandboxes.md). Those with a question behind
//! them (**Q1** to **Q9** there) are what the measuring of the server agent decides. They stand here and nowhere else.

use std::ops::RangeInclusive;

pub const MIB: i64 = 1 << 20;

/// `memory_mb` of one (Q4).
pub const MEMORY_MB: RangeInclusive<i64> = 128..=8_192;
/// Without a word about it, where all of them together may have twice as much.
pub const MEMORY_USUAL_MB: i64 = 512;
/// The part of what a server's containers have that all its sandboxes may have together: one in so many (Q5).
pub const CEILING_PART: i64 = 4;
/// The same as the operator may say it, in MB, beside 0 for none: the smallest sandbox has to fit.
pub const CEILING_MB: RangeInclusive<u32> = 128..=1_048_576;

/// `cpus`, in thousandths.
pub const CPU_MILLIS: RangeInclusive<i64> = 250..=4_000;
pub const CPU_USUAL_MILLIS: i64 = 1_000;

/// `disk_mb` (Q2).
pub const DISK_MB: RangeInclusive<i64> = 256..=10_240;
pub const DISK_USUAL_MB: i64 = 1_024;

/// How long one lives, all that is added later included, in seconds.
pub const LIFETIME_S: RangeInclusive<i64> = 60..=86_400;
pub const LIFETIME_USUAL_S: i64 = 900;

/// So many files of a project's own code may be on their way at once, and so many terminals open: the people who use
/// that app share them.
pub const PER_APP: usize = 16;

/// Processes and threads of each user in it (Q3).
pub const PIDS: i64 = 512;
/// Its connections to the outside: at once, and new ones a second (Q7).
pub const CONNECTIONS: i64 = 512;
pub const CONNECTIONS_PER_S: i64 = 100;
/// The layers of an image together (Q8).
pub const IMAGE_BYTES_MAX: i64 = 2 << 30;
/// Its part of the processor and of the disk's time beside an app's 100.
pub const WEIGHT: i64 = 10;

/// The addresses a server has for all its containers.
pub const ADDRESSES: i64 = 253;
/// How many of them its sandboxes have at most, those that rest after one included.
pub const ADDRESSES_MAX: i64 = 128;
/// So many stay free of sandboxes, however many apps there are: an app's next version always finds one.
pub const ADDRESSES_LEFT: i64 = 32;

/// What may wait at once for all sandboxes of a server: their variables, for as long as they do not run. All of it goes
/// to the server with every desired state, and an agent takes 8 MiB of that at most.
pub const WAITING_BYTES_MAX: i64 = 2 * MIB;

/// So many ports of one sandbox have an address at most.
pub const ADDRESSED_PORTS: usize = 8;
/// Where each of their names has to stand in a certificate: so many names in one, so many left when the next ones are
/// ordered, and so many certificates within seven days. Let's Encrypt gives 50 for one domain, and every app needs one.
pub const NAMES_IN_ONE: usize = 50;
pub const NAMES_LEFT: i64 = 10;
pub const CERTIFICATES_A_WEEK: i64 = 10;
/// No name is given out of a certificate that ends sooner. A sandbox lives a day at most.
pub const NAMES_GOOD_FOR: time::Duration = time::Duration::days(2);
/// Where commands and paths begin without a word about it.
pub const FOLDER: &str = "/work";
