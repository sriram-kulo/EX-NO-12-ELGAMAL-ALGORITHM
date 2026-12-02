# EX-NO-12-ELGAMAL-ALGORITHM

## AIM:
To Implement ELGAMAL ALGORITHM

## ALGORITHM:

1. ElGamal Algorithm is a public-key cryptosystem based on the Diffie-Hellman key exchange and relies on the difficulty of solving the discrete logarithm problem.

2. Initialization:
   - Select a large prime \( p \) and a primitive root \( g \) modulo \( p \) (these are public values).
   - The receiver chooses a private key \( x \) (a random integer), and computes the corresponding public key \( y = g^x \mod p \).

3. Key Generation:
   - The public key is \( (p, g, y) \), and the private key is \( x \).

4. Encryption:
   - The sender picks a random integer \( k \), computes \( c_1 = g^k \mod p \), and \( c_2 = m \times y^k \mod p \), where \( m \) is the message.
   - The ciphertext is the pair \( (c_1, c_2) \).

5. Decryption:
   - The receiver computes \( s = c_1^x \mod p \), and then calculates the plaintext message \( m = c_2 \times s^{-1} \mod p \), where \( s^{-1} \) is the modular inverse of \( s \).

6. Security: The security of the ElGamal algorithm relies on the difficulty of solving the discrete logarithm problem in a large prime field, making it secure for encryption.

## Program:
```
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define MAX_PRIME 46340U

static int read_uint(const char *prompt, unsigned int *value)
{
	char line[128];
	char *start, *end;
	unsigned long parsed;

	printf("%s", prompt);
	if (!fgets(line, sizeof line, stdin))
		return 0;

	start = line;
	while (isspace((unsigned char)*start))
		++start;
	if (*start == '-')
		return 0;

	errno = 0;
	parsed = strtoul(start, &end, 10);
	if (start == end || errno == ERANGE || parsed > UINT_MAX)
		return 0;
	while (isspace((unsigned char)*end))
		++end;
	if (*end != '\0')
		return 0;

	*value = (unsigned int)parsed;
	return 1;
}

static int is_prime(unsigned int value)
{
	if (value < 2)
		return 0;
	for (unsigned int divisor = 2; divisor <= value / divisor; ++divisor) {
		if (value % divisor == 0)
			return 0;
	}
	return 1;
}

static unsigned int mod_pow(unsigned int base, unsigned int exponent,
							unsigned int modulus)
{
	uint64_t result = 1;
	uint64_t factor = base % modulus;

	while (exponent > 0) {
		if (exponent & 1U)
			result = (result * factor) % modulus;
		factor = (factor * factor) % modulus;
		exponent >>= 1;
	}
	return (unsigned int)result;
}

static int is_primitive_root(unsigned int g, unsigned int p)
{
	unsigned int remaining = p - 1;

	for (unsigned int factor = 2; factor <= remaining / factor; ++factor) {
		if (remaining % factor != 0)
			continue;
		if (mod_pow(g, (p - 1) / factor, p) == 1)
			return 0;
		do {
			remaining /= factor;
		} while (remaining % factor == 0);
	}
	if (remaining > 1 && mod_pow(g, (p - 1) / remaining, p) == 1)
		return 0;
	return 1;
}

static int mod_inverse(unsigned int value, unsigned int modulus,
					   unsigned int *inverse)
{
	int64_t old_r = modulus, r = value;
	int64_t old_t = 0, t = 1;

	while (r != 0) {
		int64_t quotient = old_r / r;
		int64_t next = old_r - quotient * r;
		old_r = r;
		r = next;
		next = old_t - quotient * t;
		old_t = t;
		t = next;
	}
	if (old_r != 1)
		return 0;
	old_t %= modulus;
	if (old_t < 0)
		old_t += modulus;
	*inverse = (unsigned int)old_t;
	return 1;
}

int main(void)
{
	unsigned int p, g, private_key, ephemeral_key, message;
	unsigned int public_key, c1, shared_secret, c2;
	unsigned int decryption_secret, secret_inverse, decrypted;

	if (!read_uint("Enter prime p (5-46340): ", &p) ||
		!read_uint("Enter primitive root g: ", &g) ||
		!read_uint("Enter recipient private key x: ", &private_key) ||
		!read_uint("Enter sender ephemeral key k: ", &ephemeral_key) ||
		!read_uint("Enter message m (0 <= m < p): ", &message)) {
		fprintf(stderr, "Invalid integer input.\n");
		return 1;
	}

	if (p < 5 || p > MAX_PRIME || !is_prime(p)) {
		fprintf(stderr, "p must be a prime between 5 and %u.\n", MAX_PRIME);
		return 1;
	}
	if (g < 2 || g > p - 2 || !is_primitive_root(g, p)) {
		fprintf(stderr, "g must be a primitive root modulo p.\n");
		return 1;
	}
	if (private_key < 1 || private_key > p - 2) {
		fprintf(stderr, "Private key x must be between 1 and p - 2.\n");
		return 1;
	}
	if (ephemeral_key < 1 || ephemeral_key > p - 2) {
		fprintf(stderr, "Ephemeral key k must be between 1 and p - 2.\n");
		return 1;
	}
	if (message >= p) {
		fprintf(stderr, "Message m must be less than p.\n");
		return 1;
	}

	public_key = mod_pow(g, private_key, p);
	c1 = mod_pow(g, ephemeral_key, p);
	shared_secret = mod_pow(public_key, ephemeral_key, p);
	c2 = (unsigned int)(((uint64_t)message * shared_secret) % p);

	decryption_secret = mod_pow(c1, private_key, p);
	if (!mod_inverse(decryption_secret, p, &secret_inverse)) {
		fprintf(stderr, "Could not compute the modular inverse.\n");
		return 1;
	}
	decrypted = (unsigned int)(((uint64_t)c2 * secret_inverse) % p);

	printf("\nPublic parameters: p = %u, g = %u\n", p, g);
	printf("Recipient public key y = g^x mod p: %u\n", public_key);
	printf("Ciphertext (c1, c2): (%u, %u)\n", c1, c2);
	printf("Decryption secret s = c1^x mod p: %u\n", decryption_secret);
	printf("Recovered message: %u\n", decrypted);

	if (decrypted != message) {
		fprintf(stderr, "Decryption failed: recovered message does not match.\n");
		return 1;
	}
	printf("ElGamal encryption/decryption successful.\n");
	return 0;
}
```


## Output:
<img width="445" height="243" alt="image" src="https://github.com/user-attachments/assets/9c2c3bd9-8f4e-4493-a9a5-4cda8eec8568" />


## Result:
The program is executed successfully.
