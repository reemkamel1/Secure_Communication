
#ifndef AES_MODULE_H
#define AES_MODULE_H

#include <Arduino.h>
#include <mbedtls/aes.h>
#include <cstring>

namespace AESModule {

  static const size_t KEY_SIZE = 32;
  static const size_t IV_SIZE = 16;
  static const size_t BLOCK_SIZE = 16;

  // Maximum plaintext size supported by this module.
  static const size_t MAX_PLAINTEXT_SIZE = 160;

  size_t encryptedSize(size_t inputLength) {
    if (inputLength == 0 || inputLength > MAX_PLAINTEXT_SIZE) {
      return 0;
    }

    return ((inputLength / BLOCK_SIZE) + 1) * BLOCK_SIZE;
  }

  bool encrypt(
    const uint8_t* key,
    const uint8_t* iv,
    const uint8_t* plaintext,
    size_t plaintextLength,
    uint8_t* ciphertext,
    size_t ciphertextCapacity,
    size_t* ciphertextLength
  ) {
    if (key == nullptr || iv == nullptr ||
        plaintext == nullptr || ciphertext == nullptr ||
        ciphertextLength == nullptr) {
      return false;
    }

    size_t required = encryptedSize(plaintextLength);

    if (required == 0 || ciphertextCapacity < required) {
      return false;
    }

    uint8_t padded[MAX_PLAINTEXT_SIZE + BLOCK_SIZE] = {};
    uint8_t workingIV[IV_SIZE] = {};

    memcpy(padded, plaintext, plaintextLength);

    uint8_t padding =
      (uint8_t)(required - plaintextLength);

    memset(
      padded + plaintextLength,
      padding,
      padding
    );

    memcpy(workingIV, iv, IV_SIZE);

    mbedtls_aes_context context;
    mbedtls_aes_init(&context);

    int result = mbedtls_aes_setkey_enc(
      &context,
      key,
      256
    );

    if (result == 0) {
      result = mbedtls_aes_crypt_cbc(
        &context,
        MBEDTLS_AES_ENCRYPT,
        required,
        workingIV,
        padded,
        ciphertext
      );
    }

    mbedtls_aes_free(&context);

    memset(padded, 0, sizeof(padded));
    memset(workingIV, 0, sizeof(workingIV));

    if (result != 0) {
      memset(ciphertext, 0, ciphertextCapacity);
      return false;
    }

    *ciphertextLength = required;
    return true;
  }

  bool decrypt(
    const uint8_t* key,
    const uint8_t* iv,
    const uint8_t* ciphertext,
    size_t ciphertextLength,
    uint8_t* plaintext,
    size_t plaintextCapacity,
    size_t* plaintextLength
  ) {
    if (key == nullptr || iv == nullptr ||
        ciphertext == nullptr || plaintext == nullptr ||
        plaintextLength == nullptr) {
      return false;
    }

    if (ciphertextLength == 0 ||
        ciphertextLength % BLOCK_SIZE != 0 ||
        ciphertextLength > MAX_PLAINTEXT_SIZE + BLOCK_SIZE ||
        plaintextCapacity < ciphertextLength) {
      return false;
    }

    uint8_t workingIV[IV_SIZE] = {};

    memcpy(workingIV, iv, IV_SIZE);

    mbedtls_aes_context context;
    mbedtls_aes_init(&context);

    int result = mbedtls_aes_setkey_dec(
      &context,
      key,
      256
    );

    if (result == 0) {
      result = mbedtls_aes_crypt_cbc(
        &context,
        MBEDTLS_AES_DECRYPT,
        ciphertextLength,
        workingIV,
        ciphertext,
        plaintext
      );
    }

    mbedtls_aes_free(&context);
    memset(workingIV, 0, sizeof(workingIV));

    if (result != 0) {
      memset(plaintext, 0, plaintextCapacity);
      return false;
    }

    // Validate PKCS#7 padding.
    uint8_t padding = plaintext[ciphertextLength - 1];

    if (padding == 0 || padding > BLOCK_SIZE ||
        padding > ciphertextLength) {
      memset(plaintext, 0, plaintextCapacity);
      return false;
    }

    uint8_t difference = 0;

    for (size_t i = 0; i < padding; i++) {
      difference |=
        plaintext[ciphertextLength - 1 - i] ^ padding;
    }

    if (difference != 0) {
      memset(plaintext, 0, plaintextCapacity);
      return false;
    }

    size_t actualLength = ciphertextLength - padding;

    if (actualLength > MAX_PLAINTEXT_SIZE ||
        actualLength >= plaintextCapacity) {
      memset(plaintext, 0, plaintextCapacity);
      return false;
    }

    plaintext[actualLength] = '\0';
    *plaintextLength = actualLength;

    return true;
  }

}

#endif
