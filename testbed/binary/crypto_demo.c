/*
 * crypto_demo.c - CryptoBOM-Guard C/OpenSSL Binary Scanner Testbed
 *
 * Purpose:
 *   Demonstrates real OpenSSL cryptographic API calls (MD5 and AES-128-CBC)
 *   compiled into a Linux ELF binary so Member 2's Rust-based ELF scanner can
 *   detect cryptographic usage via ELF symbol tables (.dynsym / .symtab) and
 *   linked OpenSSL references.
 *
 * Build (Ubuntu / WSL2):
 *   sudo apt install -y build-essential libssl-dev
 *   gcc -Wall -Wextra -O2 crypto_demo.c -o crypto_demo -lcrypto
 *
 * Security Note:
 *   MD5 is intentionally used here for local security scanner testing only.
 *   Never use MD5 or hardcoded demo keys in production software.
 */

#include <openssl/evp.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_hex(const char *label, const unsigned char *buf, size_t len) {
    printf("%s", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
    printf("\n");
}

static int run_openssl_md5(const char *input) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        fprintf(stderr, "EVP_MD_CTX_new failed\n");
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;

    /* Intentionally weak OpenSSL MD5 call for ELF symbol detection */
    if (EVP_DigestInit_ex(ctx, EVP_md5(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, input, strlen(input)) != 1 ||
        EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1) {
        fprintf(stderr, "OpenSSL MD5 digest failed\n");
        EVP_MD_CTX_free(ctx);
        return -1;
    }

    EVP_MD_CTX_free(ctx);
    print_hex("[1] OpenSSL MD5 Digest : ", digest, digest_len);
    return 0;
}

static int run_openssl_aes_128_cbc(const unsigned char *plaintext, size_t plaintext_len) {
    /* Demo-only key & IV for local ELF binary scanner testbed */
    const unsigned char key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    const unsigned char iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fprintf(stderr, "EVP_CIPHER_CTX_new failed\n");
        return -1;
    }

    unsigned char ciphertext[128];
    unsigned char decrypted[128];
    int len = 0;
    int ciphertext_len = 0;
    int decrypted_len = 0;

    /* Real OpenSSL AES-128-CBC encryption call */
    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) != 1 ||
        EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, (int)plaintext_len) != 1) {
        fprintf(stderr, "OpenSSL AES-128 encryption failed\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len = len;

    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) {
        fprintf(stderr, "OpenSSL AES-128 final block failed\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len += len;
    EVP_CIPHER_CTX_free(ctx);

    print_hex("[2] OpenSSL AES-128-CBC: ", ciphertext, (size_t)ciphertext_len);

    /* Decrypt to verify end-to-end correctness */
    EVP_CIPHER_CTX *dec_ctx = EVP_CIPHER_CTX_new();
    if (!dec_ctx) {
        return -1;
    }

    if (EVP_DecryptInit_ex(dec_ctx, EVP_aes_128_cbc(), NULL, key, iv) != 1 ||
        EVP_DecryptUpdate(dec_ctx, decrypted, &len, ciphertext, ciphertext_len) != 1) {
        EVP_CIPHER_CTX_free(dec_ctx);
        return -1;
    }
    decrypted_len = len;

    if (EVP_DecryptFinal_ex(dec_ctx, decrypted + len, &len) != 1) {
        EVP_CIPHER_CTX_free(dec_ctx);
        return -1;
    }
    decrypted_len += len;
    decrypted[decrypted_len] = '\0';
    EVP_CIPHER_CTX_free(dec_ctx);

    printf("    Decrypted Plaintext: %s\n", (char *)decrypted);
    return 0;
}

int main(void) {
    const char *sample_message = "CryptoBOM-Guard ELF Binary Test Payload";

    printf("=== CryptoBOM-Guard: C/OpenSSL Binary Testbed ===\n");
    printf("Payload: %s\n\n", sample_message);

    if (run_openssl_md5(sample_message) != 0) {
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }

    if (run_openssl_aes_128_cbc((const unsigned char *)sample_message, strlen(sample_message)) != 0) {
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
