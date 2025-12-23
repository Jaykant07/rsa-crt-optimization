#include <iostream>
#include <vector>
#include <chrono>
#include <stdexcept>
#include <algorithm>

#include <boost/multiprecision/cpp_int.hpp>

using boost::multiprecision::cpp_int;
using namespace std;
using namespace std::chrono;

/* --------------------------------------------------
   Helper Functions
-------------------------------------------------- */

cpp_int mod_pos(const cpp_int &a, const cpp_int &n) {
    cpp_int r = a % n;
    return (r < 0) ? r + n : r;
}

cpp_int extended_gcd(const cpp_int &a, const cpp_int &b, cpp_int &x, cpp_int &y) {
    if (b == 0) {
        x = 1;
        y = 0;
        return a;
    }
    cpp_int x1, y1;
    cpp_int g = extended_gcd(b, a % b, x1, y1);
    x = y1;
    y = x1 - (a / b) * y1;
    return g;
}

cpp_int mod_inverse(const cpp_int &a, const cpp_int &n) {
    cpp_int x, y;
    cpp_int g = extended_gcd(a, n, x, y);
    if (g != 1)
        throw runtime_error("Inverse does not exist");
    return mod_pos(x, n);
}

/* --------------------------------------------------
   Modular Exponentiation
-------------------------------------------------- */

// Binary modular exponentiation (baseline)
cpp_int modexp_binary(cpp_int base, cpp_int exp, const cpp_int &mod) {
    base = mod_pos(base, mod);
    cpp_int result = 1;

    while (exp > 0) {
        if (exp & 1)
            result = mod_pos(result * base, mod);
        base = mod_pos(base * base, mod);
        exp >>= 1;
    }
    return result;
}

/*
   CORRECT fixed-window modular exponentiation
   (safe, simple, and mathematically correct)
*/
cpp_int modexp_window(cpp_int base, cpp_int exp, const cpp_int &mod, int window = 4) {
    base = mod_pos(base, mod);
    cpp_int result = 1;

    // Precompute base^i for i = 1 .. 2^window - 1
    int table_size = 1 << window;
    vector<cpp_int> table(table_size);
    table[1] = base;

    for (int i = 2; i < table_size; i++) {
        table[i] = mod_pos(table[i - 1] * base, mod);
    }

    // Convert exponent to binary string (MSB → LSB)
    vector<int> bits;
    cpp_int tmp = exp;
    while (tmp > 0) {
        bits.push_back((tmp & 1) ? 1 : 0);
        tmp >>= 1;
    }
    reverse(bits.begin(), bits.end());

    int i = 0;
    int n = bits.size();

    while (i < n) {
        if (bits[i] == 0) {
            result = mod_pos(result * result, mod);
            i++;
        } else {
            int value = 0;
            int len = 0;
            int max_len = min(window, n - i);

            for (int j = 0; j < max_len; j++) {
                value = (value << 1) | bits[i + j];
                len++;
            }

            for (int k = 0; k < len; k++)
                result = mod_pos(result * result, mod);

            result = mod_pos(result * table[value], mod);
            i += len;
        }
    }

    return result;
}

/* --------------------------------------------------
   RSA Structures
-------------------------------------------------- */

struct RSAKey {
    cpp_int n, e, d;
    cpp_int p, q, dp, dq, qinv;
};

/* --------------------------------------------------
   RSA Decryption Variants
-------------------------------------------------- */

cpp_int rsa_standard(const cpp_int &C, const RSAKey &key) {
    return modexp_binary(C, key.d, key.n);
}

cpp_int rsa_crt(const cpp_int &C, const RSAKey &key) {
    cpp_int mp = modexp_binary(C % key.p, key.dp, key.p);
    cpp_int mq = modexp_binary(C % key.q, key.dq, key.q);
    cpp_int h = mod_pos(key.qinv * (mp - mq), key.p);
    return mq + h * key.q;
}

cpp_int rsa_crt_optimized(const cpp_int &C, const RSAKey &key) {
    cpp_int mp = modexp_window(C % key.p, key.dp, key.p);
    cpp_int mq = modexp_window(C % key.q, key.dq, key.q);
    cpp_int h = mod_pos(key.qinv * (mp - mq), key.p);
    return mq + h * key.q;
}

/* --------------------------------------------------
   MAIN
-------------------------------------------------- */

int main() {
    cout << "RSA CRT Optimization Benchmark\n\n";

    cpp_int p("170141183460469231731687303715884229429");
    cpp_int q("170141183460469231731687303715885093471");

    RSAKey key;
    key.p = p;
    key.q = q;
    key.n = p * q;
    cpp_int phi = (p - 1) * (q - 1);

    key.e = 65537;
    key.d = mod_inverse(key.e, phi);
    key.dp = key.d % (p - 1);
    key.dq = key.d % (q - 1);
    key.qinv = mod_inverse(q, p);

    cpp_int M("12345678901234567890");
    cpp_int C = modexp_binary(M, key.e, key.n);

    cout << "Correctness check:\n";
    cout << rsa_standard(C, key) << "\n";
    cout << rsa_crt(C, key) << "\n";
    cout << rsa_crt_optimized(C, key) << "\n\n";

    int iterations = 200;

    auto bench = [&](auto func, const string &name) {
        auto start = high_resolution_clock::now();
        for (int i = 0; i < iterations; i++) {
            volatile cpp_int x = func(C, key);
            (void)x;
        }
        auto end = high_resolution_clock::now();
        cout << name << ": "
             << duration_cast<milliseconds>(end - start).count()
             << " ms\n";
    };

    bench(rsa_standard, "Standard RSA");
    bench(rsa_crt, "CRT RSA");
    bench(rsa_crt_optimized, "Optimized CRT RSA");

    return 0;
}
