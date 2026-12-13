use super::*;
use crate::decompile::calls::FloatLane;

fn put(dst: &mut Vec<u8>, value: u32) {
    let extra = if value < 128 {
        0
    } else if value < 16384 {
        1
    } else {
        2
    };
    assert!(value < 1 << 21);
    let bits = (value << (extra + 1)) | ((1 << extra) - 1);
    dst.extend_from_slice(&bits.to_le_bytes()[..=extra]);
}

fn record_at(data: &mut Vec<u8>, fields: &[u32]) -> u32 {
    let at = u32::try_from(data.len()).unwrap();
    for &value in fields {
        put(data, value);
    }
    at
}

fn ty(data: &mut Vec<u8>, base: u32, name: &[u8]) -> u32 {
    let label = record_at(data, &[u32::try_from(name.len()).unwrap()]);
    data.extend_from_slice(name);
    let at = record_at(data, &[0, base, 48, label, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    at << 7 | TYPE_DEFINITION
}

fn metadata() -> Vec<u8> {
    // Append records to the ELF fixture's CoreLib namespace.
    super::super::tests::managed_fixture()[0x300..0x3a0].to_vec()
}

fn read(data: &[u8], owner: u32, entries: impl ExactSizeIterator<Item = (u32, u32)>) -> Entries {
    let code = Region {
        name: String::new(),
        segment: None,
        file_offset: 0,
        file_size: 0x10000,
        address: Some(0),
        loaded: true,
        writable: false,
        executable: true,
    };
    let count = u32::try_from(entries.len()).unwrap();
    let mut map = count.to_le_bytes().to_vec();
    for (i, (pc, sig)) in entries.enumerate() {
        if i == 0 {
            map.push(7);
            map.extend_from_slice(&owner.to_le_bytes());
            put(&mut map, 16);
        } else {
            map.push(4);
        }
        put(&mut map, sig);
        let rel = i32::try_from(pc).unwrap() - i32::try_from(map.len()).unwrap();
        map.extend_from_slice(&rel.to_le_bytes());
    }
    decode(data, 0, &map, &code).unwrap()
}

#[test]
fn native_aot_owner_walk_is_shared_by_the_whole_run() {
    let mut data = metadata();
    let at = record_at(&mut data, &[0, 0, 48, 12, 0, 0, 0, 3000]);
    for _ in 0..3000 {
        put(&mut data, 32);
    }
    // Four further lists take a repeated walk beyond the old budget.
    for _ in 0..4 {
        put(&mut data, 3000);
        for _ in 0..3000 {
            put(&mut data, 32);
        }
    }
    put(&mut data, 0);
    let entries = read(
        &data,
        TYPE_DEFINITION << 25 | at,
        (0..3000).map(|pc| (pc, 112)),
    );
    for pc in 0..3000 {
        assert_eq!(entries.signature(pc).unwrap().registers().len(), 0);
        assert!(!entries.void(pc));
    }
}

#[test]
fn native_aot_duplicate_consensus_is_local() {
    let data = metadata();
    // Offset 120 has an invalid void parameter. Neither order can win.
    let entries = read(
        &data,
        TYPE_REFERENCE << 25 | 8,
        [
            (4, 112),
            (8, 112),
            (12, 120),
            (4, 120),
            (8, 112),
            (12, 112),
            (16, 112),
        ]
        .into_iter(),
    );
    for pc in [4, 12] {
        assert_eq!(entries.signature(pc), None);
    }
    for pc in [8, 16] {
        assert_eq!(entries.signature(pc).unwrap().result(), Class::Void);
        assert!(!entries.no_inputs(pc));
    }
}

#[test]
fn native_aot_register_banks_and_storage() {
    let mut data = metadata();
    let obj = ty(&mut data, 0, b"Object");
    let parent = ty(&mut data, obj, b"Base");
    let child = ty(&mut data, parent, b"Child");
    let value = ty(&mut data, obj, b"ValueType");
    let enumeration = ty(&mut data, value, b"Enum");
    let choice = ty(&mut data, enumeration, b"Choice");
    let single = ty(&mut data, value, b"Single");
    let double = ty(&mut data, value, b"Double");
    let structure = ty(&mut data, value, b"Pair");
    let interface = ty(&mut data, 0, b"I");
    data[(interface >> 7) as usize] = 64;
    let [array, byref, pointer, vector, generic] = [1, 2, 0x32, 0x37, 0x3c].map(|kind| {
        let blob = record_at(&mut data, &[child, 2, 0, 0]) << 7 | kind;
        record_at(&mut data, &[blob]) << 7 | 0x3e
    });
    let mut test = |cc, result, args: &[u32]| {
        let at = record_at(
            &mut data,
            &[cc, 0, result, u32::try_from(args.len()).unwrap()],
        );
        for &arg in args {
            put(&mut data, arg);
        }
        put(&mut data, 0);
        read(&data, TYPE_REFERENCE << 25 | 8, [(1, at)].into_iter()).signature(1)
    };
    for result in [
        obj, child, interface, choice, array, byref, pointer, vector, single, double,
    ] {
        let sig = test(0, result, &[single, choice, double, byref]).unwrap();
        assert!(sig.registers().eq([
            ("xmm0", Some(FloatLane::Float)),
            ("rdi", None),
            ("xmm1", Some(FloatLane::Double)),
            ("rsi", None)
        ]));
    }
    assert_eq!(
        test(32, double, &[pointer; 5]).unwrap().registers().len(),
        6
    );
    assert_eq!(test(0, single, &[double; 8]).unwrap().registers().len(), 8);
    for kind in [structure, generic, value] {
        assert_eq!(test(0, kind, &[]), None);
        assert_eq!(test(32, obj, &[kind]), None);
    }
    for cc in [5, 16, 64, 96] {
        assert_eq!(test(cc, obj, &[]), None);
    }
    assert_eq!(test(32, obj, &[pointer; 6]), None);
    assert_eq!(test(0, obj, &[double; 9]), None);
}
