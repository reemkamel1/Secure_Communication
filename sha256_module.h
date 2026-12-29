
#ifndef SHA256_MODULE_H
#define SHA256_MODULE_H

#include <Arduino.h>
#include <mbedtls/sha256.h>
#include <cstring>
#include "hmac_module.h"

namespace SHA256Module {

  static const size_t HASH_SIZE = 32;
  static const size_t HKDF_HASH_SIZE = 32;
  static const size_t HKDF_MAX_OUTPUT = 255 * 32;

  // =========================================
  // SHA256 HASH
  // =========================================

  inline bool hashData(
    const uint8_t* input,
    size_t inputLength,
    uint8_t* output
  ) {
    if (input == nullptr ||
        inputLength == 0 ||
        output == nullptr) {
      return false;
    }

    return mbedtls_sha256(
      input,
      inputLength,
      output,
      0
    ) == 0;
  }

  // =========================================
  // HKDF-SHA256
  // RFC 5869
  // =========================================

  inline bool deriveKey(
    const uint8_t* inputKey,
    size_t inputKeyLength,
    const uint8_t* salt,
    size_t saltLength,
    const uint8_t* info,
    size_t infoLength,
    uint8_t* output,
    size_t outputLength
  ) {

    if (inputKey == nullptr ||
        inputKeyLength == 0 ||
        output == nullptr ||
        outputLength == 0 ||
        outputLength > HKDF_MAX_OUTPUT) {
      return false;
    }

    if ((saltLength > 0 && salt == nullptr) ||
        (infoLength > 0 && info == nullptr)) {
      return false;
    }

    // -----------------------------------------
    // HKDF-Extract
    // PRK = HMAC(salt, IKM)
    // -----------------------------------------

    uint8_t zeroSalt[HKDF_HASH_SIZE] = {};
    uint8_t prk[HKDF_HASH_SIZE] = {};

    const uint8_t* actualSalt =
      (saltLength == 0) ? zeroSalt : salt;

    size_t actualSaltLength =
      (saltLength == 0)
      ? sizeof(zeroSalt)
      : saltLength;

    if (!HMACModule::calculate(
          actualSalt,
          actualSaltLength,
          inputKey,
          inputKeyLength,
          prk)) {

      memset(prk, 0, sizeof(prk));
      return false;
    }

    // -----------------------------------------
    // HKDF-Expand
    // T(0) = empty
    // T(i) = HMAC(PRK, T(i-1) | info | counter)
    // -----------------------------------------

    uint8_t previous[HKDF_HASH_SIZE] = {};
    uint8_t block[HKDF_HASH_SIZE] = {};

    size_t previousLength = 0;
    size_t generated = 0;

    uint16_t counter = 1;

    // Fixed-size buffer avoids dynamic allocation.
    // info is limited to 256 bytes.
    uint8_t message[
      HKDF_HASH_SIZE + 256 + 1
    ] = {};

    if (infoLength > 256) {
      memset(prk, 0, sizeof(prk));
      return false;
    }

    while (generated < outputLength) {

      size_t messageLength = 0;

      // Previous block T(i-1)
      if (previousLength > 0) {

        memcpy(
          message,
          previous,
          previousLength
        );

        messageLength += previousLength;
      }

      // Context information
      if (infoLength > 0) {

        memcpy(
          message + messageLength,
          info,
          infoLength
        );

        messageLength += infoLength;
      }

      // Block counter
      message[messageLength++] =
        (uint8_t)counter;

      // Calculate next block
      if (!HMACModule::calculate(
            prk,
            sizeof(prk),
            message,
            messageLength,
            block)) {

        memset(prk, 0, sizeof(prk));
        memset(previous, 0, sizeof(previous));
        memset(block, 0, sizeof(block));
        memset(message, 0, sizeof(message));

        return false;
      }

      memcpy(
        previous,
        block,
        sizeof(previous)
      );

      previousLength = sizeof(previous);

      // Copy only the required bytes
      size_t remaining =
        outputLength - generated;

      size_t copyLength =
        (remaining < sizeof(block))
        ? remaining
        : sizeof(block);

      memcpy(
        output + generated,
        block,
        copyLength
      );

      generated += copyLength;

      counter++;
    }

    // -----------------------------------------
    // Clear temporary key material
    // -----------------------------------------

    memset(prk, 0, sizeof(prk));
    memset(previous, 0, sizeof(previous));
    memset(block, 0, sizeof(block));
    memset(message, 0, sizeof(message));
    memset(zeroSalt, 0, sizeof(zeroSalt));

    return true;
  }

}

#endif
