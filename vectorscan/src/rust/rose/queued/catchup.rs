// Copyright (c) 2015-2018, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Merge one batch of active Rose suffix queues in place. See
//! rose/catchup.c and util/pqueue.h in the original Vectorscan source.
//! Each iterator covers this batch only, in raw end-offset order.
//! On entry queues are in increasing engine order. Preserve the last
//! active queue even when it has no matches.

use std::iter::Peekable;

fn head<T, I: Iterator<Item = (usize, T)>>(q: &mut Peekable<I>) -> usize {
    q.peek().unwrap().0
}

fn deliver<T, I: Iterator<Item = (usize, T)>>(
    q: &mut Peekable<I>,
    through: usize,
    report: &mut impl FnMut(T, usize) -> bool,
) -> bool {
    while let Some((end, event)) = q.next_if(|&(end, _)| end <= through) {
        if report(event, end) {
            return true;
        }
    }
    false
}

pub(in crate::rust) fn merge<T, I: Iterator<Item = (usize, T)>>(
    queues: &mut [Peekable<I>],
    limit: usize,
    report: &mut impl FnMut(T, usize) -> bool,
) -> bool {
    let mut len = 0;
    for index in 0..queues.len() {
        // The final queue can report directly through the first pending
        // match. A tie belongs to this queue, even on early termination.
        if index + 1 == queues.len() {
            let end = if len == 0 {
                limit
            } else {
                head(&mut queues[0])
            };
            if deliver(&mut queues[index], end, report) {
                return true;
            }
        }
        let Some(&(end, _)) = queues[index].peek() else {
            continue;
        };
        debug_assert!(end <= limit);
        queues.swap(index, len);
        let mut i = len;
        len += 1;
        while i > 0 {
            let parent = (i - 1) / 2;
            if head(&mut queues[parent]) < end {
                break;
            }
            queues.swap(i, parent);
            i = parent;
        }
    }
    while len != 0 {
        // Drain the winner up to and including the runner-up's end.
        let through = match len {
            1 => limit,
            2 => head(&mut queues[1]),
            _ => head(&mut queues[1]).min(head(&mut queues[2])),
        };
        if deliver(&mut queues[0], through, report) {
            return true;
        }
        if queues[0].peek().is_none() {
            len -= 1;
            if len == 0 {
                break;
            }
            queues.swap(0, len);
        }
        // Unlike insertion, a replacement stays above equal children.
        // If both children beat it and tie, promote the left one.
        let end = head(&mut queues[0]);
        let mut i = 0;
        while 2 * i + 1 < len {
            let mut child = 2 * i + 1;
            if child + 1 < len && head(&mut queues[child + 1]) < head(&mut queues[child]) {
                child += 1;
            }
            if head(&mut queues[child]) >= end {
                break;
            }
            queues.swap(i, child);
            i = child;
        }
    }
    false
}
