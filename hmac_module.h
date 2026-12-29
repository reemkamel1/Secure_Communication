
#ifndef HMAC_MODULE_H
#define HMAC_MODULE_H

#include <Arduino.h>
#include <mbedtls/md.h>
#include <cstring>

namespace HMACModule {

  static const size_t KEY_SIZE = 32;
  static const size_t MAC_SIZE = 32;

  bool calculate(
    const uint8_t* key,
    size_t keyLength,
    const uint8_t* data,
    size_t dataLength,
    uint8_t* output
  ) {
    if (key == nullptr || keyLength == 0 ||
        data == nullptr || dataLength == 0 ||
        output == nullptr) {
      return false;
    }

    const mbedtls_md_info_t* md =
      mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (md == nullptr) {
      return false;
    }

    int result = mbedtls_md_hmac(
      md,
      key,
      keyLength,
      data,
      dataLength,
      output
    );

    return result == 0;
  }

  // Constant-time MAC comparison.
  bool verify(
    const uint8_t* expected,
    const uint8_t* actual,
    size_t length
  ) {
    if (expected == nullptr || actual == nullptr || length == 0) {
      return false;
    }

    uint8_t difference = 0;

    for (size_t i = 0; i < length; i++) {
      difference |= expected[i] ^ actual[i];
    }

    return difference == 0;
  }

  bool authenticate(
    const uint8_t* key,
    size_t keyLength,
    const uint8_t* data,
    size_t dataLength,
    const uint8_t* receivedMac,
    size_t receivedMacLength
  ) {
    if (receivedMac == nullptr || receivedMacLength != MAC_SIZE) {
      return false;
    }

    uint8_t calculatedMac[MAC_SIZE] = {};

    bool success = calculate(
      key,
      keyLength,
      data,
      dataLength,
      calculatedMac
    );

    bool valid = success &&
      verify(calculatedMac, receivedMac, MAC_SIZE);

    memset(calculatedMac, 0, sizeof(calculatedMac));

    return valid;
  }

}

#endif
