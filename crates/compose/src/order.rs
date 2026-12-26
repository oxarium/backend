//! The order of the start: whoever waits for another one starts in a later wave.

use std::collections::HashMap;

/// What each of `names` waits for gives the wave that it starts in, from 0. A name that is not there
/// is waited for by nobody. Err: one that waits for itself in the end.
pub(crate) fn waves<'a, W>(names: &[&'a str], waits_for: impl Fn(usize) -> W) -> Result<Vec<usize>, usize>
where
    W: IntoIterator<Item = &'a str>,
{
    let index: HashMap<&str, usize> = names.iter().enumerate().map(|(n, name)| (*name, n)).collect();
    let waits: Vec<Vec<usize>> = (0..names.len())
        .map(|n| waits_for(n).into_iter().filter_map(|other| index.get(other).copied()).collect())
        .collect();
    let mut open: Vec<usize> = waits.iter().map(Vec::len).collect();
    let mut waited_by = vec![Vec::new(); names.len()];
    for (n, others) in waits.iter().enumerate() {
        for other in others {
            waited_by[*other].push(n);
        }
    }
    let mut wave = vec![0; names.len()];
    let mut ready: Vec<usize> = (0..names.len()).filter(|n| open[*n] == 0).collect();
    while let Some(one) = ready.pop() {
        for next in &waited_by[one] {
            wave[*next] = wave[*next].max(wave[one] + 1);
            open[*next] -= 1;
            if open[*next] == 0 {
                ready.push(*next);
            }
        }
    }
    // Whoever is still open waits for another one that is: going on from one to the next ends in the
    // circle.
    let Some(mut one) = open.iter().position(|n| *n > 0) else { return Ok(wave) };
    let mut seen = vec![false; names.len()];
    while !std::mem::replace(&mut seen[one], true) {
        one = waits[one].iter().copied().find(|other| open[*other] > 0).unwrap_or(one);
    }
    Err(one)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(services: &[(&'static str, &'static [&'static str])]) -> Result<Vec<usize>, usize> {
        let names: Vec<&str> = services.iter().map(|(name, _)| *name).collect();
        waves(&names, |n| services[n].1.iter().copied())
    }

    #[test]
    fn whoever_waits_comes_later() {
        assert_eq!(of(&[("web", &["db", "cache"]), ("db", &[]), ("cache", &["db"])]), Ok(vec![2, 0, 1]));
        assert_eq!(of(&[]), Ok(vec![]));
        // One that is not there is waited for by nobody.
        assert_eq!(of(&[("web", &["gone"])]), Ok(vec![0]));
    }

    #[test]
    fn a_circle_is_named() {
        assert_eq!(of(&[("a", &["a"])]), Err(0));
        // `out` waits for the circle and is not in it.
        assert_eq!(of(&[("out", &["b"]), ("b", &["c"]), ("c", &["b"])]), Err(1));
    }
}
