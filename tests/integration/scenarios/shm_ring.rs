//! Unit tests for the QEMU VSHM shared-memory binary layout and ring helpers.
use crate::open::shm_ring::*;

#[test]
fn wire_struct_sizes_and_offsets_match_spec() {
    assert_eq!(core::mem::size_of::<ShmCmdRaw>(), 512);
    assert_eq!(core::mem::size_of::<ShmEventRaw>(), 256);
    assert_eq!(core::mem::size_of::<ShmTouchContactRaw>(), 8);
    assert_eq!(core::mem::size_of::<ShmTouchFrameRaw>(), 64);

    let ev = ShmEventRaw::default();
    let base = &ev as *const _ as usize;
    assert_eq!(&ev.seq as *const _ as usize - base, 0x00);
    assert_eq!(&ev.kind as *const _ as usize - base, 0x04);
    assert_eq!(&ev.flags as *const _ as usize - base, 0x06);
    assert_eq!(&ev.req_id as *const _ as usize - base, 0x08);
    assert_eq!(&ev.status as *const _ as usize - base, 0x0c);
    assert_eq!(&ev.arg0 as *const _ as usize - base, 0x10);
    assert_eq!(&ev.arg1 as *const _ as usize - base, 0x14);
    assert_eq!(&ev.timestamp_ns as *const _ as usize - base, 0x18);
    assert_eq!(&ev.payload_len as *const _ as usize - base, 0x20);
    assert_eq!(&ev.payload as *const _ as usize - base, 0x24);
}

#[test]
fn ring_read_wrapped_handles_contiguous_and_wrapped_spans() {
    let mut ring = [0u8; 64];
    for (i, b) in ring.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut out = [0u8; 16];
    // Contiguous read [10..20)
    assert_eq!(ring_read_wrapped(&ring, 30, 0, 10, 10, &mut out), Ok(()));
    assert_eq!(&out[..10], &(10u8..20).collect::<Vec<_>>()[..]);

    // Wrapped read spanning boundary [60..68) -> indices 60..64, 0..4
    assert_eq!(ring_read_wrapped(&ring, 80, 32, 60, 8, &mut out), Ok(()));
    assert_eq!(&out[..8], &[60, 61, 62, 63, 0, 1, 2, 3]);

    // Zero-length read is allowed at exact head
    assert_eq!(ring_read_wrapped(&ring, 80, 80, 80, 0, &mut out), Ok(()));

    // Overflow & out-of-window bounds must error cleanly
    assert_eq!(ring_read_wrapped(&ring, 200, 100, 110, 8, &mut out), Err(-5));
    assert_eq!(ring_read_wrapped(&ring, 80, 32, 20, 8, &mut out), Err(-22));
    assert_eq!(ring_read_wrapped(&ring, 80, 32, 76, 8, &mut out), Err(-22));
}

#[test]
fn ring_write_wrapped_wraps_and_truncates_oversized_writes() {
    let mut ring = [0u8; 16];
    let h1 = ring_write_wrapped(&mut ring, 12, b"ABCDEF");
    assert_eq!(h1, 18);
    assert_eq!(&ring[12..16], b"ABCD");
    assert_eq!(&ring[0..2], b"EF");

    // Writing more bytes than ring capacity preserves the newest 16 bytes
    let big: Vec<u8> = (0u8..24).collect();
    let h2 = ring_write_wrapped(&mut ring, 18, &big);
    assert_eq!(h2, 42);
    // Starting head for kept 16 bytes = 18 + 8 = 26 -> 26 & 15 = 10
    for k in 0..16 {
        assert_eq!(ring[(26 + k) & 15], (8 + k) as u8);
    }
}

#[test]
fn large_reply_holds_next_result_until_the_host_copies_it() {
    use crate::app_api::{Api, Caller};

    let mut api = Api::default();
    let caller = Caller::Preview(11);
    let target = 7;
    assert_eq!(api.expose(target, &["read"]), "ok\n");
    let id = api.call(caller, Some(target), target, "read", "-", 0).unwrap();
    assert!(api.take(target).starts_with("ok "));
    let second = "cd".repeat(1024);
    assert_eq!(api.reply(target, id, &second), "ok\n");

    let mut window = LargeResponse::new(u32::MAX);
    let mut ack = 0;
    let first = vec![b'a'; 1024];
    let mut shared = first.clone();
    let first_seq = window.publish(true);
    assert_eq!(first_seq, 1);
    assert!(window.blocked(ack));
    assert!(api.active(), "the unread command must not consume the result");
    assert_eq!(shared, first);

    ack = first_seq;
    assert!(!window.blocked(ack));
    shared = api.result(caller, id).into_bytes();
    assert_eq!(shared, format!("ok {second}\n").as_bytes());
    assert!(!api.active());
    let second_seq = window.publish(true);
    assert!(window.blocked(ack), "the old ack cannot release the second reply");
    assert!(!window.blocked(second_seq));

    window.reset_session();
    assert!(!window.blocked(0));
    window.publish(false);
    assert!(!window.blocked(0), "older hosts do not send acks");
}

#[test]
fn payload_and_json_helpers() {
    assert_eq!(split_nul_pair(b"calc\0Calculator\0extra"), (&b"calc"[..], &b"Calculator"[..]));
    assert_eq!(split_nul_pair(b"calc"), (&b"calc"[..], &[][..]));

    let mut escaped = String::new();
    json_escape_into(&mut escaped, "a\"b\\c\nd\x01");
    assert_eq!(escaped, "a\\\"b\\\\c\\nd");
}
