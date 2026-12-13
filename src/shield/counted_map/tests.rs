use super::*;

/// The count follows every way an entry is added or removed; a stale count
/// would let a capped map grow past its cap or keep a full one refusing keys.
#[test]
fn len_follows_inserts_and_removals() {
    let map: CountedMap<String, u32> = CountedMap::new();
    for (i, key) in ["a", "b", "c", "d"].into_iter().enumerate() {
        let MapEntry::Vacant(slot) = map.entry(key.to_string()) else {
            panic!("{key} is new");
        };
        slot.insert(u32::try_from(i).unwrap());
    }
    assert_eq!(map.len(), 4);

    // Updating an existing key does not count it twice.
    let MapEntry::Occupied(mut o) = map.entry("a".to_string()) else {
        panic!("a was inserted");
    };
    *o.get_mut() = 10;
    drop(o);
    map.upsert("b".to_string(), 11);
    assert_eq!(map.len(), 4);

    // A vacant slot left unfilled adds nothing.
    drop(map.entry("e".to_string()));
    assert_eq!(map.len(), 4);

    assert_eq!(map.remove("a"), Some(10));
    assert_eq!(map.remove("a"), None);
    assert_eq!(map.len(), 3);

    map.retain(|key, _| key.as_str() != "c");
    assert_eq!(map.len(), 2);

    let mut seen = Vec::new();
    map.for_each(|key, value| seen.push((key.clone(), *value)));
    seen.sort();
    assert_eq!(seen, [("b".to_string(), 11), ("d".to_string(), 3)]);
}

/// Concurrent inserts, removals and sweeps (`retain`, which subtracts what it
/// removed only after its pass) of overlapping keys leave the count equal to
/// the entries actually stored.
#[test]
fn len_is_exact_under_contention() {
    let map: CountedMap<u32, u32> = CountedMap::new();
    std::thread::scope(|s| {
        let sweeper = &map;
        s.spawn(move || {
            for round in 0..200u32 {
                sweeper.retain(|key, _| (key + round) % 5 != 0);
            }
        });
        for t in 0..4u32 {
            let map = &map;
            s.spawn(move || {
                for i in 0..2_000u32 {
                    let key = (i * 7 + t) % 500;
                    if i % 3 == 0 {
                        map.remove(&key);
                    } else if let MapEntry::Vacant(slot) = map.entry(key) {
                        slot.insert(t);
                    }
                }
            });
        }
    });
    let mut stored = 0;
    map.for_each(|_, _| stored += 1);
    assert_eq!(map.len(), stored);
}
