
#ifndef ECDH_MODULE_H
#define ECDH_MODULE_H

#include <Arduino.h>
#include <esp_random.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>

namespace ECDHModule {

  static mbedtls_ecdh_context context;
  static bool initialized = false;
  static bool keyGenerated = false;

  static uint8_t publicKey[100];
  static size_t publicKeyLength = 0;

  // Mbed TLS RNG callback using ESP32 hardware RNG
  static int rngCallback(void *ctx, unsigned char *output, size_t length) {
    (void)ctx;

    if (output == nullptr || length == 0) {
      return -1;
    }

    esp_fill_random(output, length);
    return 0;
  }

  bool begin() {
    if (initialized) {
      return true;
    }

    mbedtls_ecdh_init(&context);

    int result = mbedtls_ecdh_setup(
      &context,
      MBEDTLS_ECP_DP_SECP256R1
    );

    if (result != 0) {
      Serial.printf("ECDH Setup Failed: -0x%04X\n", -result);
      mbedtls_ecdh_free(&context);
      return false;
    }

    initialized = true;
    Serial.println("ECDH P-256 Initialized!");

    return true;
  }

  bool generateKeyPair() {
    if (!initialized) {
      Serial.println("ECDH Not Initialized!");
      return false;
    }

    publicKeyLength = 0;

    int result = mbedtls_ecdh_make_public(
      &context,
      &publicKeyLength,
      publicKey,
      sizeof(publicKey),
      rngCallback,
      nullptr
    );

    if (result != 0) {
      Serial.printf("ECDH Key Generation Failed: -0x%04X\n", -result);
      return false;
    }

    keyGenerated = true;

    Serial.println("ECDH Key Pair Generated!");
    return true;
  }

  bool getPublicKey(uint8_t *output, size_t outputSize, size_t *outputLength) {
    if (!keyGenerated || output == nullptr || outputLength == nullptr) {
      return false;
    }

    if (outputSize < publicKeyLength) {
      return false;
    }

    memcpy(output, publicKey, publicKeyLength);
    *outputLength = publicKeyLength;

    return true;
  }

  void printPublicKey() {
    if (!keyGenerated) {
      Serial.println("No Public Key Available!");
      return;
    }

    Serial.println("Public Key:");

    for (size_t i = 0; i < publicKeyLength; i++) {
      Serial.printf("%02X", publicKey[i]);

      if (i < publicKeyLength - 1) {
        Serial.print(" ");
      }
    }

    Serial.println();
    Serial.printf("Public Key Length: %u bytes\n",
                  (unsigned int)publicKeyLength);
  }

  bool computeSharedSecret(
    const uint8_t *peerPublicKey,
    size_t peerPublicKeyLength,
    uint8_t *sharedSecret,
    size_t secretSize,
    size_t *secretLength
  ) {
    if (!initialized || !keyGenerated ||
        peerPublicKey == nullptr ||
        sharedSecret == nullptr ||
        secretLength == nullptr) {
      return false;
    }

    int result = mbedtls_ecdh_read_public(
      &context,
      peerPublicKey,
      peerPublicKeyLength
    );

    if (result != 0) {
      Serial.printf("Peer Public Key Error: -0x%04X\n", -result);
      return false;
    }

    result = mbedtls_ecdh_calc_secret(
      &context,
      secretLength,
      sharedSecret,
      secretSize,
      rngCallback,
      nullptr
    );

    if (result != 0) {
      Serial.printf("Shared Secret Error: -0x%04X\n", -result);
      return false;
    }

    return true;
  }

  void end() {
    if (initialized) {
      mbedtls_ecdh_free(&context);
      initialized = false;
      keyGenerated = false;
      publicKeyLength = 0;
    }
  }
}

#endif
