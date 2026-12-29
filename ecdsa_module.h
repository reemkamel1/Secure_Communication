#ifndef ECDSA_MODULE_H
#define ECDSA_MODULE_H

#include <Arduino.h>
#include <cstring>
#include "key_manager.h"
#include "sha256_module.h"

namespace ECDSAModule {
  static const size_t MAX_SIGNATURE_SIZE = 80;

  inline bool signData(const uint8_t* data, size_t length,
                       uint8_t* signature, size_t capacity,
                       size_t* signatureLength) {
    if (!data || !length || !signature || !signatureLength) return false;
    uint8_t hash[32] = {};
    bool ok = SHA256Module::hashData(data, length, hash) &&
              KeyManager::signHash(hash, sizeof(hash), signature,
                                  capacity, signatureLength);
    memset(hash, 0, sizeof(hash));
    return ok;
  }

  inline bool verifyData(const uint8_t* data, size_t length,
                         const uint8_t* signature, size_t signatureLength) {
    if (!data || !length || !signature || !signatureLength) return false;
    uint8_t hash[32] = {};
    bool ok = SHA256Module::hashData(data, length, hash) &&
              KeyManager::verifyHashWithTrustedPeer(hash, sizeof(hash),
                                                   signature, signatureLength);
    memset(hash, 0, sizeof(hash));
    return ok;
  }
}

#endif
