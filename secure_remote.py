import secrets
from typing import Tuple
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import binascii


# Fast Modular Exponentiation
def modexp(base: int, exp: int, mod: int) -> int:
    if mod <= 0:
        raise ValueError("Modulus must be positive")
    if exp < 0:
        raise ValueError("Negative exponents are not supported")
    base %= mod
    result = 1 % mod
    e = exp
    while e > 0:
        if e & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        e >>= 1
    return result


# Miller–Rabin
_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29)


def _decompose_n_minus_1(n: int) -> Tuple[int, int]:
    d = n - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1
    return s, d


# helpers for Miller-Rabin
# checks if a is a MR witness that n is composite
def _is_composite_witness(a: int, n: int, s: int, d: int) -> bool:
    x = modexp(a, d, n)
    if x == 1 or x == n - 1:
        return False
    for _ in range(s - 1):
        x = (x * x) % n
        if x == n - 1:
            return False
    return True


# check prime
def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    s, d = _decompose_n_minus_1(n)

    for _ in range(max(1, rounds)):
        a = secrets.randbelow(n - 3) + 2  
        if _is_composite_witness(a, n, s, d):
            return False
    return True


# functions for p generation

# Returns a random odd integer with the top bit set
def random_odd_int(bits: int) -> int:
    if bits < 2:
        raise ValueError("bits must be >= 2")
    x = secrets.randbits(bits)
    x |= (1 << (bits - 1))
    x |= 1
    return x


# gens probable prime using Miller-Rabin algorithm
def generate_probable_prime(bits: int, mr_rounds: int = 64) -> int:
    while True:
        cand = random_odd_int(bits)
        if is_probable_prime(cand, rounds=mr_rounds):
            return cand


# gens a safe prime p = 2*q + 1 with q prime.
def generate_safe_prime(bits: int, mr_rounds: int = 64) -> int:
    if bits < 3:
        raise ValueError("bits must be >= 3 for a safe prime")
    q_bits = max(2, bits - 1)
    while True:
        q = generate_probable_prime(q_bits, mr_rounds)
        p = 2 * q + 1
        if p.bit_length() < bits:
            q_bits = bits - 1
            continue
        if is_probable_prime(p, rounds=mr_rounds):
            return p


# a generation
def generate_private_a(q: int, min_bits: int = 256) -> int:
    if q <= 2:
        raise ValueError("q must be > 2")
    while True:
        a = secrets.randbelow(q - 1) + 1  # uniform in [1, q-1]
        if a.bit_length() >= min_bits:
            return a


# computes g^a
def compute_public_key(g: int, a: int, p: int) -> int:
    if not (1 < g < p):
        raise ValueError("g must satisfy 1 < g < p")
    return modexp(g, a, p)


# Encode shared secret S in big-endian
def encode_shared_big_endian(S: int, p: int) -> bytes:
    size = (p.bit_length() + 7) // 8
    return S.to_bytes(size, byteorder='big', signed=False)


def derive_aes128_key(S: int, p: int) -> Tuple[bytes, bytes]:
    S_bytes = encode_shared_big_endian(S, p)
    digest = hashlib.sha256(S_bytes).digest()
    key16 = digest[:16]
    return S_bytes, key16


# decrypts the text
def aes_cbc_decrypt_hex(key16: bytes, iv_hex: str, ct_hex: str) -> bytes:
    iv = binascii.unhexlify(iv_hex)
    ct = binascii.unhexlify(ct_hex)

    cipher = AES.new(key16, AES.MODE_CBC, iv=iv)
    pt = cipher.decrypt(ct)
    return unpad(pt, AES.block_size)



#----------------------------------------
# new code for SRP
#----------------------------------------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def int_to_bytes(n: int, length: int = None) -> bytes:
    if n < 0:
        raise ValueError("Only non-negative integers supported")
    if length is None:
        if n == 0:
            length = 1
        else:
            length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, "big")

def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def compute_x(salt_hex: str, password: str, iterations: int = 1000) -> int:
    salt = bytes.fromhex(salt_hex)
    pw_bytes = password.encode("ascii")

    data = salt + pw_bytes
    digest = sha256(data)
    for _ in range(iterations - 1):
        digest = sha256(digest)

    return bytes_to_int(digest)


def compute_k(p: int, g: int) -> int:
    p_bytes = int_to_bytes(p)   
    g_bytes = int_to_bytes(g)   
    digest = sha256(p_bytes + g_bytes)
    return bytes_to_int(digest)


def compute_gb_from_B(B: int, k: int, g: int, x: int, p: int) -> int:
    gx = modexp(g, x, p)
    term = (B - (k * gx) % p) % p
    return term  


def compute_u(A: int, gb: int, p: int) -> int:
    A_bytes = int_to_bytes(A)
    gb_bytes = int_to_bytes(gb)
    digest = sha256(A_bytes + gb_bytes)
    return bytes_to_int(digest)


def compute_shared_key(gb: int, a: int, u: int, x: int, p: int) -> int:
    exponent = a + u * x
    S = modexp(gb, exponent, p)
    return S


def xor_bytes(b1: bytes, b2: bytes) -> bytes:
    if len(b1) != len(b2):
        raise ValueError("xor_bytes: inputs must have same length")
    return bytes(x ^ y for x, y in zip(b1, b2))


def compute_M1(p: int, g: int, username: str, salt_hex: str, A: int, gb: int, S: int) -> bytes:
    Hp = sha256(int_to_bytes(p))
    Hg = sha256(int_to_bytes(g))
    Hp_xor_Hg = xor_bytes(Hp, Hg)          
    H_username = sha256(username.encode("ascii"))

    salt = bytes.fromhex(salt_hex)
    A_bytes  = int_to_bytes(A)
    gb_bytes = int_to_bytes(gb)
    S_bytes  = int_to_bytes(S)

    data = Hp_xor_Hg + H_username + salt + A_bytes + gb_bytes + S_bytes
    return sha256(data)  


def compute_M2(A: int, M1: bytes, S: int) -> bytes:
    A_bytes = int_to_bytes(A)
    S_bytes = int_to_bytes(S)
    data = A_bytes + M1 + S_bytes
    return sha256(data)


# main used for DH
#part 1
# First part of part 2 DH. Generating P and public key
BITS = 1024
p = int(233000556327543348946447470779219175150430130236907257523476085501968599658761371268535640963004707302492862642690597042148035540759198167263992070601617519279204228564031769469422146187139698860509698350226540759311033166697559129871348428777658832731699421786638279199926610332604408923157248859637890960407)
q = (p - 1) // 2
#a = generate_private_a(q)
a = 109435471922498990189805001847158361303540595363963046890304499003589669818135880618225051325556283371144876096857210005229948530441537714672459602241219063666284931142599413651927321026127731110764742113685028012802732610072999817608750590618604864552392559359883031143283968521283430359324489363035895858820
g = 5
username = "ctucke24"
password = "gigmania"
salt_hex = "234c402b"
iterations = 1000

#A = compute_public_key(g, a, p)
A = int(227577098442330912351795029130745859196072511033079767897856086457409627093269382614078945856226361578078218909354239230889978256160327879666207663216537494059585623847985802817382552789196093658558170709040927463142362878913801283838982464793445641166693897424686412801809750215824076726802886800444288819777)
B = int(49664453145345585721905455356397041561447412723354892635767188342614666542154042597567253549974645482779334555619371172097940403528976338307148212181375289850731630171219948129208333028907133754592109797231038898562237590284781420112682641583132284723963574962006095071037785063798733967212811180246021382432)


print(f"Safe prime p: {p}")
print(f"p bit length     : {p.bit_length()} bits")
print(f"q is prime?      : {is_probable_prime(q)}")
print("\n")
print(f"Private key a (dec): {a}")
print(f"Generator g      : {g}")
print(f"Public key A     : {A}")
print("\n")

# SRP
x = compute_x(salt_hex, password, iterations)
k = compute_k(p, g)
gb = compute_gb_from_B(B, k, g, x, p)
u = compute_u(A, gb, p)
S = compute_shared_key(gb, a, u, x, p)
M1 = compute_M1(p, g, username, salt_hex, A, gb, S)
M2 = compute_M2(A, M1, S)



print(f"x (hashed password) = {x}")
print(f"k = {k}")
print(f"g^b (mod p) = {gb}")
print(f"u = {u}")
print(f"Shared secret S = {S}")
print("M1 (hex) =", M1.hex())
print("M2 (hex) =", M2.hex())