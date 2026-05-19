// Port of primes.c

fn is_odd_prime(n: i32) -> bool {
    let mut d = 3i64;
    while d * d <= n as i64 {
        if n % d as i32 == 0 {
            return false;
        }
        d += 2;
    }
    true
}

pub fn find_largest_prime(upper_bound: i32) -> i32 {
    if upper_bound < 2 {
        return 0;
    }
    if upper_bound == 2 {
        return 2;
    }
    let mut n = if upper_bound % 2 == 0 {
        upper_bound - 1
    } else {
        upper_bound
    };
    while !is_odd_prime(n) {
        n -= 2;
    }
    n
}
