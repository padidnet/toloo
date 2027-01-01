//! Hard-coded bootstrap relay, room/thread catalog, and private-chat helpers.
//!
//! The o3 relay is pinned to `85.17.146.101` with SSH-mimic available on the
//! standard SSH port `22` through the SSH-aware multiplexer. Top-level rooms
//! group threads; thread identities are deterministic 32-byte stream
//! identifiers derived from
//! `SHA-256("toloo-bootstrap-channel-v1:<category>/<subcategory>/<channel>")`.

/// Hard-coded o3 relay invite URI (native Stealth TCP on port 55501).
pub const BOOTSTRAP_RELAY_URI: &str = "fanak://relay/85.17.146.101:55501?pk=j3c6_a1z4HCjJI3qdgUS-7coII7vlkdmF4ELqMEXAzo&psk=qreg59YfbhXS3mTFZmfif3EyL-826HCVx0mJWhh2rUY&h=6ad60b4d,b9697e0a,a4173f4b,a680f35e&s=92,142&j=4,124,199&i1=quic";

/// Preferred TLS Noise-over-WebSocket ingress for the o3 relay. It is served
/// through Cloudflare's HTTPS edge in front of Caddy, using real TLS and the
/// wildcard certificate for `*.w4r.app`.
pub const BOOTSTRAP_RELAY_WSS_URL: &str = "wss://o3-relay.w4r.app";

/// Optional plaintext Noise-over-WebSocket ingress override via
/// `TOLOO_BOOTSTRAP_WS_URL`. No default WS ingress is pinned for o3.
pub const BOOTSTRAP_RELAY_WS_URL: &str = "";

/// Remote relay host for display.
pub const BOOTSTRAP_RELAY_HOST: &str = "85.17.146.101";
/// Remote relay TCP port for display.
pub const BOOTSTRAP_RELAY_PORT: u16 = 55501;
/// Remote relay SSH-facing TCP port. Port 22 is shared by the real OpenSSH
/// daemon and the Toloo SSH-mimic transport through an SSH-aware multiplexer.
pub const BOOTSTRAP_RELAY_SSH_PORT: u16 = 22;

/// One bootstrap channel/room with its deterministic room/channel identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrapChannel {
    pub category_id: &'static str,
    pub category_name: &'static str,
    pub subcategory_id: &'static str,
    pub subcategory_name: &'static str,
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// 32-byte room/channel identity (`room_or_tag` on the wire).
    pub room_id: [u8; 32],
}

impl BootstrapChannel {
    /// Lowercase hex of the 32-byte room/channel identity.
    pub fn identity_hex(&self) -> String {
        crate::api::encode_hex(&self.room_id)
    }

    /// Stable label `category / subcategory / channel`.
    pub fn path(&self) -> String {
        format!(
            "{} / {} / {}",
            self.category_name, self.subcategory_name, self.name
        )
    }
}

/// Complete hard-coded channel catalog (4 categories, 8 subcategories, 24 channels).
pub const BOOTSTRAP_CHANNELS: &[BootstrapChannel] = &[
    BootstrapChannel {
        category_id: "community",
        category_name: "Community",
        subcategory_id: "general",
        subcategory_name: "General",
        id: "lobby",
        name: "Lobby",
        description: "Main community lobby and first contact channel.",
        room_id: [
            0x5c, 0xd3, 0xa8, 0x31, 0x38, 0x87, 0x93, 0xd7, 0xce, 0x62, 0x45, 0x2a, 0x96, 0x9a,
            0x47, 0xb1, 0xc4, 0x07, 0x99, 0x48, 0x38, 0x2a, 0xe1, 0x68, 0x3c, 0x80, 0xbd, 0xc4,
            0x3e, 0xd7, 0xa2, 0xa3,
        ],
    },
    BootstrapChannel {
        category_id: "community",
        category_name: "Community",
        subcategory_id: "general",
        subcategory_name: "General",
        id: "introductions",
        name: "Introductions",
        description: "Say hello and share who you are.",
        room_id: [
            0x24, 0x6b, 0x08, 0x70, 0x77, 0x77, 0x3b, 0x2c, 0x6f, 0xec, 0xb5, 0x3f, 0xd2, 0x59,
            0xd6, 0xfe, 0xd4, 0x52, 0x7c, 0x14, 0xf3, 0x3c, 0x97, 0x86, 0x9f, 0x67, 0x61, 0x51,
            0x94, 0xdb, 0xe7, 0xba,
        ],
    },
    BootstrapChannel {
        category_id: "community",
        category_name: "Community",
        subcategory_id: "general",
        subcategory_name: "General",
        id: "announcements",
        name: "Announcements",
        description: "Read-only style updates and release notes.",
        room_id: [
            0x24, 0x48, 0x5d, 0x43, 0xa8, 0x72, 0xc2, 0xc5, 0x41, 0x43, 0x29, 0x4e, 0xd2, 0xbb,
            0xc8, 0xf0, 0x85, 0x2c, 0x7b, 0x69, 0x20, 0xd0, 0xd6, 0x6c, 0x42, 0xff, 0x3b, 0x47,
            0xf0, 0xe0, 0x5c, 0x5c,
        ],
    },
    BootstrapChannel {
        category_id: "community",
        category_name: "Community",
        subcategory_id: "support",
        subcategory_name: "Support",
        id: "help-desk",
        name: "Help Desk",
        description: "Ask for help with Toloo clients and accounts.",
        room_id: [
            0x3a, 0xe6, 0xc6, 0xf1, 0xf8, 0x01, 0xf0, 0x58, 0x25, 0xf6, 0xd9, 0x1f, 0x36, 0x2e,
            0x93, 0xc2, 0x7c, 0xac, 0x22, 0x08, 0x20, 0xa8, 0xb1, 0x61, 0x4b, 0x25, 0x39, 0x49,
            0x18, 0xbd, 0xb9, 0xda,
        ],
    },
    BootstrapChannel {
        category_id: "community",
        category_name: "Community",
        subcategory_id: "support",
        subcategory_name: "Support",
        id: "bug-reports",
        name: "Bug Reports",
        description: "Report reproducible client and relay issues.",
        room_id: [
            0x9a, 0x27, 0x6d, 0x65, 0x78, 0xe2, 0x19, 0xef, 0x8a, 0x10, 0xe5, 0x15, 0x3a, 0x82,
            0x06, 0x00, 0xc1, 0x0d, 0x3d, 0xad, 0xf8, 0xd4, 0x69, 0x2e, 0x63, 0x35, 0x67, 0xec,
            0xd2, 0xdc, 0x25, 0x32,
        ],
    },
    BootstrapChannel {
        category_id: "community",
        category_name: "Community",
        subcategory_id: "support",
        subcategory_name: "Support",
        id: "feature-requests",
        name: "Feature Requests",
        description: "Discuss ideas for the next milestones.",
        room_id: [
            0xce, 0xf4, 0xbf, 0x3f, 0x6c, 0x4b, 0xe6, 0xb5, 0xb8, 0xbf, 0x8d, 0xc3, 0x96, 0x79,
            0xe1, 0xb9, 0xd2, 0x95, 0xa9, 0x48, 0xd6, 0x2b, 0x0e, 0x9e, 0xa5, 0x07, 0x5c, 0xec,
            0x9c, 0xff, 0xe9, 0xa3,
        ],
    },
    BootstrapChannel {
        category_id: "technology",
        category_name: "Technology",
        subcategory_id: "systems",
        subcategory_name: "Systems",
        id: "linux",
        name: "Linux & Systems",
        description: "Linux desktop, packaging, and system integration.",
        room_id: [
            0xc9, 0xa5, 0x49, 0x23, 0x46, 0x0d, 0x47, 0x66, 0xf7, 0x82, 0x0c, 0x65, 0xdb, 0x7b,
            0x06, 0xaa, 0x18, 0xa7, 0xf2, 0x95, 0x8d, 0xa5, 0xa0, 0x7e, 0x8c, 0xce, 0x27, 0xf7,
            0x39, 0x36, 0x57, 0xaf,
        ],
    },
    BootstrapChannel {
        category_id: "technology",
        category_name: "Technology",
        subcategory_id: "systems",
        subcategory_name: "Systems",
        id: "networking",
        name: "Networking",
        description: "Transport, relays, Noise, and mesh routing.",
        room_id: [
            0x6e, 0x8f, 0x39, 0xb1, 0x20, 0x52, 0xc6, 0x26, 0xb4, 0x3a, 0x6f, 0xa2, 0x3c, 0x88,
            0xa1, 0x3f, 0x5a, 0x55, 0x6a, 0xe5, 0xd1, 0x24, 0xe4, 0xcb, 0x9c, 0x5e, 0x70, 0xd4,
            0x8b, 0x5b, 0xbd, 0x24,
        ],
    },
    BootstrapChannel {
        category_id: "technology",
        category_name: "Technology",
        subcategory_id: "systems",
        subcategory_name: "Systems",
        id: "rust",
        name: "Rust & Tooling",
        description: "Rust architecture, GPUI, and developer tooling.",
        room_id: [
            0x05, 0x18, 0xaa, 0xb6, 0x7c, 0x78, 0x80, 0xbc, 0x3b, 0xcc, 0x17, 0x68, 0xdb, 0xe8,
            0x20, 0x1a, 0x7e, 0xc6, 0x1e, 0xca, 0x39, 0xf8, 0x7d, 0x12, 0x96, 0x27, 0xad, 0x84,
            0xdc, 0x61, 0x23, 0x2a,
        ],
    },
    BootstrapChannel {
        category_id: "technology",
        category_name: "Technology",
        subcategory_id: "mobile-web",
        subcategory_name: "Mobile & Web",
        id: "android",
        name: "Android",
        description: "GPUI Android client and mobile UX.",
        room_id: [
            0x34, 0xb1, 0x4f, 0xe0, 0x80, 0x2b, 0x4b, 0x8b, 0xd3, 0x4e, 0xc6, 0x77, 0x5c, 0x26,
            0xb3, 0x67, 0xb5, 0x99, 0x34, 0x6f, 0x93, 0x1e, 0x96, 0x43, 0x7a, 0x19, 0x2c, 0x12,
            0xa4, 0x40, 0xff, 0xd3,
        ],
    },
    BootstrapChannel {
        category_id: "technology",
        category_name: "Technology",
        subcategory_id: "mobile-web",
        subcategory_name: "Mobile & Web",
        id: "ios",
        name: "iOS",
        description: "GPUI iOS client and UIKit integration.",
        room_id: [
            0x23, 0x74, 0xac, 0x6b, 0x89, 0x7f, 0xc0, 0x54, 0x67, 0xbb, 0xdd, 0xf1, 0x53, 0x94,
            0xd9, 0x2b, 0xf2, 0x7f, 0x54, 0x02, 0xdb, 0xde, 0x73, 0x10, 0x33, 0x94, 0x64, 0xc3,
            0x32, 0x36, 0x46, 0x63,
        ],
    },
    BootstrapChannel {
        category_id: "technology",
        category_name: "Technology",
        subcategory_id: "mobile-web",
        subcategory_name: "Mobile & Web",
        id: "web",
        name: "Web Client",
        description: "Static SolidJS and WebAssembly client.",
        room_id: [
            0xaa, 0xb9, 0x08, 0x61, 0x9f, 0xb8, 0x54, 0xfe, 0x6d, 0x10, 0xe1, 0xbf, 0xfa, 0xb1,
            0xa1, 0xf0, 0xab, 0x31, 0x8d, 0x1d, 0x83, 0x1d, 0x3e, 0x14, 0x12, 0xd0, 0xdc, 0xd5,
            0x69, 0x06, 0x27, 0x99,
        ],
    },
    BootstrapChannel {
        category_id: "languages",
        category_name: "Languages",
        subcategory_id: "middle-east",
        subcategory_name: "Middle East",
        id: "persian",
        name: "فارسی / Persian",
        description: "Persian language and RTL shaping checks.",
        room_id: [
            0x8a, 0x15, 0xe3, 0xab, 0x5d, 0xf2, 0xb6, 0xa4, 0xc5, 0x61, 0xca, 0x18, 0x92, 0xf8,
            0xf0, 0x5e, 0x63, 0x78, 0x08, 0xe9, 0x2f, 0x68, 0x3e, 0x65, 0xb2, 0x7c, 0x03, 0x5a,
            0x26, 0xd1, 0x91, 0x7b,
        ],
    },
    BootstrapChannel {
        category_id: "languages",
        category_name: "Languages",
        subcategory_id: "middle-east",
        subcategory_name: "Middle East",
        id: "arabic",
        name: "العربية / Arabic",
        description: "Arabic language and RTL shaping checks.",
        room_id: [
            0x5a, 0xc2, 0x67, 0xcb, 0x4f, 0xb5, 0x14, 0x23, 0x09, 0xea, 0xc1, 0xf1, 0x2f, 0xb8,
            0xcf, 0x4b, 0x16, 0x3f, 0x05, 0x20, 0xcc, 0x2c, 0x29, 0xc3, 0xc2, 0xe0, 0x48, 0xe4,
            0x49, 0x21, 0xcc, 0xf5,
        ],
    },
    BootstrapChannel {
        category_id: "languages",
        category_name: "Languages",
        subcategory_id: "middle-east",
        subcategory_name: "Middle East",
        id: "hebrew",
        name: "עברית / Hebrew",
        description: "Hebrew language and RTL shaping checks.",
        room_id: [
            0xd8, 0x9c, 0x0c, 0xda, 0x21, 0x67, 0x4c, 0x82, 0x11, 0xc5, 0xbb, 0xe8, 0x90, 0xdc,
            0x5a, 0xbb, 0xe5, 0x55, 0xf9, 0x0a, 0x60, 0x6e, 0xae, 0x0d, 0x80, 0xe4, 0x54, 0xfa,
            0x42, 0x21, 0xde, 0x3f,
        ],
    },
    BootstrapChannel {
        category_id: "languages",
        category_name: "Languages",
        subcategory_id: "south-asia",
        subcategory_name: "South Asia",
        id: "hindi",
        name: "हिन्दी / Hindi",
        description: "Hindi language and Devanagari shaping checks.",
        room_id: [
            0x90, 0x27, 0x6c, 0x59, 0x84, 0x3f, 0x3f, 0x5b, 0x24, 0x62, 0xb9, 0x36, 0xd4, 0x56,
            0x2d, 0x3e, 0x0d, 0x7f, 0xfc, 0x31, 0x14, 0xca, 0x77, 0x98, 0x3f, 0x54, 0x83, 0xca,
            0xb9, 0x9e, 0x70, 0x4f,
        ],
    },
    BootstrapChannel {
        category_id: "languages",
        category_name: "Languages",
        subcategory_id: "south-asia",
        subcategory_name: "South Asia",
        id: "bengali",
        name: "বাংলা / Bengali",
        description: "Bengali language and script shaping checks.",
        room_id: [
            0x46, 0x0a, 0x67, 0xa6, 0x34, 0x95, 0xca, 0xd8, 0x80, 0x52, 0x14, 0x6a, 0xa8, 0x0e,
            0x29, 0x09, 0xd0, 0x0c, 0xf4, 0xe3, 0x4a, 0x05, 0x9f, 0xe8, 0xfe, 0xf5, 0x7d, 0x0b,
            0xa9, 0xd7, 0xe9, 0x1d,
        ],
    },
    BootstrapChannel {
        category_id: "languages",
        category_name: "Languages",
        subcategory_id: "south-asia",
        subcategory_name: "South Asia",
        id: "tamil",
        name: "தமிழ் / Tamil",
        description: "Tamil language and script shaping checks.",
        room_id: [
            0x09, 0xcd, 0x83, 0x80, 0x3b, 0xfa, 0x2d, 0xce, 0x74, 0x38, 0x51, 0x92, 0x04, 0x76,
            0x73, 0xed, 0x58, 0x03, 0x22, 0x98, 0x16, 0xb4, 0x15, 0x5b, 0xa3, 0x0a, 0xb9, 0xdd,
            0xfa, 0x10, 0x59, 0x3c,
        ],
    },
    BootstrapChannel {
        category_id: "creative",
        category_name: "Creative",
        subcategory_id: "design",
        subcategory_name: "Design",
        id: "ui-design",
        name: "UI & Design",
        description: "Visual language, layout, and interaction patterns.",
        room_id: [
            0x98, 0x34, 0xa9, 0x40, 0xe7, 0x2d, 0x0b, 0xc4, 0xd3, 0x1a, 0x73, 0xd1, 0x0d, 0x86,
            0x80, 0x0d, 0x7a, 0xb1, 0xb4, 0xee, 0x38, 0x32, 0xb2, 0x6b, 0xc2, 0x90, 0x86, 0xd4,
            0xcc, 0x25, 0xaf, 0x38,
        ],
    },
    BootstrapChannel {
        category_id: "creative",
        category_name: "Creative",
        subcategory_id: "design",
        subcategory_name: "Design",
        id: "typography",
        name: "Typography",
        description: "Fonts, fallback chains, and script coverage.",
        room_id: [
            0x28, 0x38, 0x46, 0xb9, 0x0a, 0x10, 0x1d, 0xbd, 0x44, 0x6e, 0xb0, 0xb8, 0x03, 0x1b,
            0xe8, 0x46, 0xc0, 0x30, 0x36, 0x15, 0xba, 0x22, 0xc2, 0xe6, 0x62, 0xf0, 0x52, 0x66,
            0x5c, 0x24, 0x24, 0x37,
        ],
    },
    BootstrapChannel {
        category_id: "creative",
        category_name: "Creative",
        subcategory_id: "design",
        subcategory_name: "Design",
        id: "icons-badges",
        name: "Icons & Badges",
        description: "Identity badges, icons, and embedded assets.",
        room_id: [
            0x76, 0x75, 0x5f, 0x91, 0x66, 0xe6, 0x94, 0xd1, 0x50, 0x77, 0xd3, 0x5d, 0x5e, 0x3a,
            0x6c, 0x36, 0x11, 0x07, 0x65, 0x8a, 0x84, 0x40, 0x5a, 0xfa, 0xce, 0x1e, 0x5e, 0x6f,
            0x9b, 0x3a, 0x50, 0x33,
        ],
    },
    BootstrapChannel {
        category_id: "creative",
        category_name: "Creative",
        subcategory_id: "media",
        subcategory_name: "Media",
        id: "music",
        name: "Music",
        description: "Audio attachments and media metadata.",
        room_id: [
            0x6f, 0x3d, 0x36, 0x17, 0x9f, 0x74, 0x4a, 0xfc, 0x17, 0xb0, 0x78, 0x2b, 0x38, 0xc6,
            0xb0, 0x02, 0x36, 0x53, 0x1c, 0xb3, 0xb3, 0xdf, 0x5b, 0xd3, 0xf8, 0x00, 0xff, 0x06,
            0xd3, 0x6c, 0x4b, 0x5d,
        ],
    },
    BootstrapChannel {
        category_id: "creative",
        category_name: "Creative",
        subcategory_id: "media",
        subcategory_name: "Media",
        id: "photography",
        name: "Photography",
        description: "Photo sharing, captions, and ThumbHash previews.",
        room_id: [
            0xed, 0xc1, 0x8f, 0x55, 0x23, 0xd7, 0x2c, 0x8b, 0x63, 0x4a, 0xc1, 0x1c, 0x70, 0x90,
            0x9d, 0xd2, 0x7b, 0x71, 0x36, 0xe4, 0xbf, 0x3a, 0x63, 0xe1, 0xa5, 0xcf, 0x51, 0x8b,
            0x4e, 0x6f, 0xea, 0x09,
        ],
    },
    BootstrapChannel {
        category_id: "creative",
        category_name: "Creative",
        subcategory_id: "media",
        subcategory_name: "Media",
        id: "stickers",
        name: "Video & Stickers",
        description: "Animated stickers, video, and album grouping.",
        room_id: [
            0x3f, 0xc6, 0xe9, 0x31, 0xb3, 0x65, 0x8d, 0x0f, 0x7b, 0xdc, 0x72, 0x72, 0x5c, 0x06,
            0xdb, 0xe7, 0x58, 0x0c, 0x51, 0x0c, 0x0c, 0x63, 0x36, 0x51, 0xc4, 0x84, 0x74, 0x70,
            0x67, 0x2c, 0x91, 0x10,
        ],
    },
];

/// One top-level room grouping a contiguous range of catalog threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrapRoom {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// First index into [`BOOTSTRAP_CHANNELS`] that belongs to this room.
    pub first_thread: usize,
    /// Number of threads in this room.
    pub thread_count: usize,
}

/// Hard-coded room catalog (4 rooms; each room owns 6 threads).
pub const BOOTSTRAP_ROOMS: &[BootstrapRoom] = &[
    BootstrapRoom {
        id: "community",
        name: "Community",
        description: "General conversation, introductions, support, and release updates.",
        first_thread: 0,
        thread_count: 6,
    },
    BootstrapRoom {
        id: "technology",
        name: "Technology",
        description: "Linux, networking, Rust, and mobile/web engineering threads.",
        first_thread: 6,
        thread_count: 6,
    },
    BootstrapRoom {
        id: "languages",
        name: "Languages",
        description: "Middle East and South Asia language and script chat threads.",
        first_thread: 12,
        thread_count: 6,
    },
    BootstrapRoom {
        id: "creative",
        name: "Creative",
        description: "Design, typography, icons, music, photos, and stickers.",
        first_thread: 18,
        thread_count: 6,
    },
];

/// Number of top-level rooms in the bootstrap catalog.
pub fn room_count() -> usize {
    BOOTSTRAP_ROOMS.len()
}

/// Room index that owns `thread_index`, if any.
pub fn room_for_thread(thread_index: usize) -> Option<usize> {
    BOOTSTRAP_ROOMS.iter().position(|room| {
        thread_index >= room.first_thread
            && thread_index < room.first_thread.saturating_add(room.thread_count)
    })
}

/// Inclusive-exclusive range of thread indices for `room_index`.
pub fn thread_range_for_room(room_index: usize) -> Option<std::ops::Range<usize>> {
    let room = BOOTSTRAP_ROOMS.get(room_index)?;
    Some(room.first_thread..room.first_thread + room.thread_count)
}

/// Default thread index for a room.
pub fn default_thread_for_room(room_index: usize) -> Option<usize> {
    BOOTSTRAP_ROOMS
        .get(room_index)
        .map(|room| room.first_thread)
}

/// Deterministic one-to-one stream identifier for a bootstrap private chat.
///
/// Both peers derive the same identifier from the sorted public-key pair.
pub fn private_stream_id(local_pk: &[u8; 32], peer_pk: &[u8; 32]) -> [u8; 32] {
    let (low, high) = if local_pk <= peer_pk {
        (local_pk, peer_pk)
    } else {
        (peer_pk, local_pk)
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"toloo-bootstrap-dm-v1:");
    hasher.update(low);
    hasher.update(high);
    *hasher.finalize().as_bytes()
}

/// Server-configurable pinned thread order using `category/subcategory/channel`
/// path IDs. Pinned threads stay at the top in this order while the remaining
/// threads sort by latest message activity.
pub const BOOTSTRAP_PINNED_THREADS: &[&str] = &[];

/// Return the server pin rank for a catalog thread, if pinned.
pub fn thread_pin_rank(thread_index: usize) -> Option<usize> {
    let channel = BOOTSTRAP_CHANNELS.get(thread_index)?;
    let path = format!(
        "{}/{}/{}",
        channel.category_id, channel.subcategory_id, channel.id
    );
    BOOTSTRAP_PINNED_THREADS
        .iter()
        .position(|pinned| *pinned == path)
}

/// First catalog channel (Community / General / Lobby).
pub fn default_channel() -> &'static BootstrapChannel {
    &BOOTSTRAP_CHANNELS[0]
}

/// Number of distinct categories in the bootstrap catalog.
pub fn category_count() -> usize {
    let mut count = 0usize;
    let mut last = "";
    for channel in BOOTSTRAP_CHANNELS {
        if channel.category_id != last {
            count += 1;
            last = channel.category_id;
        }
    }
    count
}

/// Number of distinct subcategories in the bootstrap catalog.
pub fn subcategory_count() -> usize {
    let mut count = 0usize;
    let mut last = ("", "");
    for channel in BOOTSTRAP_CHANNELS {
        let key = (channel.category_id, channel.subcategory_id);
        if key != last {
            count += 1;
            last = key;
        }
    }
    count
}
