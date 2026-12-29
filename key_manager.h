
#ifndef KEY_MANAGER_H
#define KEY_MANAGER_H

#include <Arduino.h>
#include <Preferences.h>
#include <esp_random.h>
#include <mbedtls/ecp.h>
#include <mbedtls/private_access.h>
#include <mbedtls/bignum.h>
#include <mbedtls/ecdsa.h>
#include <cstring>

namespace KeyManager {

  static const size_t PRIVATE_KEY_SIZE = 32;
  static const size_t PUBLIC_KEY_SIZE  = 65;

  static const char* NVS_NAMESPACE = "secure_comm";
  static const char* PRIVATE_KEY_ID = "id_priv";
  static const char* PUBLIC_KEY_ID  = "id_pub";
  static const char* PEER_KEY_ID    = "peer_pub";

  static mbedtls_ecp_keypair identityKey;
  static bool initialized = false;
  static bool keyContextInitialized = false;

  // Forward declaration
  bool getTrustedPeerPublicKey(
    uint8_t* output,
    size_t outputSize,
    size_t* outputLength
  );

  // Hardware random number generator
  static int rngCallback(
    void* context,
    unsigned char* output,
    size_t length
  ) {
    (void)context;

    if (output == nullptr || length == 0) {
      return -1;
    }

    esp_fill_random(output, length);
    return 0;
  }

  static void printHex(
    const uint8_t* data,
    size_t length
  ) {
    for (size_t i = 0; i < length; i++) {
      Serial.printf("%02X", data[i]);

      if (i + 1 < length) {
        Serial.print(" ");
      }

      if ((i + 1) % 16 == 0) {
        Serial.println();
      }
    }

    Serial.println();
  }

  // Export own public key
  static bool exportPublicKey(
    uint8_t* output,
    size_t outputSize,
    size_t* outputLength
  ) {
    if (!keyContextInitialized ||
        output == nullptr ||
        outputLength == nullptr ||
        outputSize < PUBLIC_KEY_SIZE) {
      return false;
    }

    size_t written = 0;

    int result = mbedtls_ecp_point_write_binary(
      &identityKey.MBEDTLS_PRIVATE(grp),
      &identityKey.MBEDTLS_PRIVATE(Q),
      MBEDTLS_ECP_PF_UNCOMPRESSED,
      &written,
      output,
      outputSize
    );

    if (result != 0 || written != PUBLIC_KEY_SIZE) {
      Serial.printf(
        "Public Key Export Failed: -0x%04X\n",
        -result
      );
      return false;
    }

    *outputLength = written;
    return true;
  }

  // Save identity keys in NVS
  static bool saveIdentity(Preferences& prefs) {

    uint8_t privateBytes[PRIVATE_KEY_SIZE] = {};
    uint8_t publicBytes[PUBLIC_KEY_SIZE] = {};

    size_t publicLength = 0;

    int result = mbedtls_mpi_write_binary(
      &identityKey.MBEDTLS_PRIVATE(d),
      privateBytes,
      sizeof(privateBytes)
    );

    if (result != 0) {
      Serial.printf(
        "Private Key Export Failed: -0x%04X\n",
        -result
      );

      memset(privateBytes, 0, sizeof(privateBytes));
      return false;
    }

    if (!exportPublicKey(
          publicBytes,
          sizeof(publicBytes),
          &publicLength)) {

      memset(privateBytes, 0, sizeof(privateBytes));
      return false;
    }

    size_t privateSaved = prefs.putBytes(
      PRIVATE_KEY_ID,
      privateBytes,
      sizeof(privateBytes)
    );

    size_t publicSaved = prefs.putBytes(
      PUBLIC_KEY_ID,
      publicBytes,
      publicLength
    );

    memset(privateBytes, 0, sizeof(privateBytes));
    memset(publicBytes, 0, sizeof(publicBytes));

    if (privateSaved != PRIVATE_KEY_SIZE ||
        publicSaved != PUBLIC_KEY_SIZE) {

      prefs.remove(PRIVATE_KEY_ID);
      prefs.remove(PUBLIC_KEY_ID);

      Serial.println("Failed to Save Identity Keys!");
      return false;
    }

    return true;
  }

  // Generate new ECDSA identity
  static bool generateIdentity(Preferences& prefs) {

    Serial.println("Generating ECDSA Identity Key...");

    int result = mbedtls_ecp_gen_key(
      MBEDTLS_ECP_DP_SECP256R1,
      &identityKey,
      rngCallback,
      nullptr
    );

    if (result != 0) {
      Serial.printf(
        "Identity Generation Failed: -0x%04X\n",
        -result
      );
      return false;
    }

    if (!saveIdentity(prefs)) {
      return false;
    }

    Serial.println("New Identity Generated and Saved!");

    return true;
  }

  // Load existing identity from NVS
  static bool loadIdentity(Preferences& prefs) {

    if (prefs.getBytesLength(PRIVATE_KEY_ID) != PRIVATE_KEY_SIZE ||
        prefs.getBytesLength(PUBLIC_KEY_ID) != PUBLIC_KEY_SIZE) {

      Serial.println("Stored Identity Key Size Is Invalid!");
      return false;
    }

    uint8_t privateBytes[PRIVATE_KEY_SIZE] = {};
    uint8_t publicBytes[PUBLIC_KEY_SIZE] = {};

    size_t privateRead = prefs.getBytes(
      PRIVATE_KEY_ID,
      privateBytes,
      sizeof(privateBytes)
    );

    size_t publicRead = prefs.getBytes(
      PUBLIC_KEY_ID,
      publicBytes,
      sizeof(publicBytes)
    );

    if (privateRead != PRIVATE_KEY_SIZE ||
        publicRead != PUBLIC_KEY_SIZE) {

      memset(privateBytes, 0, sizeof(privateBytes));
      memset(publicBytes, 0, sizeof(publicBytes));

      Serial.println("Failed to Read Identity Keys!");
      return false;
    }

    int result = mbedtls_ecp_group_load(
      &identityKey.MBEDTLS_PRIVATE(grp),
      MBEDTLS_ECP_DP_SECP256R1
    );

    if (result == 0) {
      result = mbedtls_mpi_read_binary(
        &identityKey.MBEDTLS_PRIVATE(d),
        privateBytes,
        sizeof(privateBytes)
      );
    }

    if (result == 0) {
      result = mbedtls_ecp_point_read_binary(
        &identityKey.MBEDTLS_PRIVATE(grp),
        &identityKey.MBEDTLS_PRIVATE(Q),
        publicBytes,
        sizeof(publicBytes)
      );
    }

    memset(privateBytes, 0, sizeof(privateBytes));

    if (result == 0) {
      result = mbedtls_ecp_check_privkey(
        &identityKey.MBEDTLS_PRIVATE(grp),
        &identityKey.MBEDTLS_PRIVATE(d)
      );
    }

    if (result == 0) {
      result = mbedtls_ecp_check_pubkey(
        &identityKey.MBEDTLS_PRIVATE(grp),
        &identityKey.MBEDTLS_PRIVATE(Q)
      );
    }

    // Verify public key matches private key
    mbedtls_ecp_point calculatedPublic;
    mbedtls_ecp_point_init(&calculatedPublic);

    if (result == 0) {
      result = mbedtls_ecp_mul(
        &identityKey.MBEDTLS_PRIVATE(grp),
        &calculatedPublic,
        &identityKey.MBEDTLS_PRIVATE(d),
        &identityKey.MBEDTLS_PRIVATE(grp).G,
        rngCallback,
        nullptr
      );
    }

    if (result == 0) {
      result = mbedtls_ecp_point_cmp(
        &calculatedPublic,
        &identityKey.MBEDTLS_PRIVATE(Q)
      );
    }

    mbedtls_ecp_point_free(&calculatedPublic);
    memset(publicBytes, 0, sizeof(publicBytes));

    if (result != 0) {
      Serial.printf(
        "Stored Identity Validation Failed: -0x%04X\n",
        -result
      );
      return false;
    }

    Serial.println("Existing Identity Loaded Successfully!");

    return true;
  }

  // Sign SHA-256 hash using own private key
  bool signHash(
    const uint8_t* hash,
    size_t hashLength,
    uint8_t* signature,
    size_t signatureSize,
    size_t* signatureLength
  ) {

    if (!initialized ||
        hash == nullptr ||
        hashLength != 32 ||
        signature == nullptr ||
        signatureLength == nullptr) {
      return false;
    }

    mbedtls_ecdsa_context context;
    mbedtls_ecdsa_init(&context);

    int result = mbedtls_ecdsa_from_keypair(
      &context,
      &identityKey
    );

    if (result == 0) {
      result = mbedtls_ecdsa_write_signature(
        &context,
        MBEDTLS_MD_SHA256,
        hash,
        hashLength,
        signature,
        signatureSize,
        signatureLength,
        rngCallback,
        nullptr
      );
    }

    mbedtls_ecdsa_free(&context);

    if (result != 0) {
      Serial.printf(
        "ECDSA Signing Failed: -0x%04X\n",
        -result
      );
      return false;
    }

    return true;
  }

  // Verify peer signature using trusted public key
  bool verifyHashWithTrustedPeer(
    const uint8_t* hash,
    size_t hashLength,
    const uint8_t* signature,
    size_t signatureLength
  ) {

    if (!initialized ||
        hash == nullptr ||
        hashLength != 32 ||
        signature == nullptr ||
        signatureLength == 0) {
      return false;
    }

    uint8_t peerPublicKey[PUBLIC_KEY_SIZE] = {};
    size_t peerLength = 0;

    if (!getTrustedPeerPublicKey(
          peerPublicKey,
          sizeof(peerPublicKey),
          &peerLength)) {

      Serial.println("Trusted Peer Key Not Found!");
      return false;
    }

    mbedtls_ecp_keypair peerKey;
    mbedtls_ecp_keypair_init(&peerKey);

    int result = mbedtls_ecp_group_load(
      &peerKey.MBEDTLS_PRIVATE(grp),
      MBEDTLS_ECP_DP_SECP256R1
    );

    if (result == 0) {
      result = mbedtls_ecp_point_read_binary(
        &peerKey.MBEDTLS_PRIVATE(grp),
        &peerKey.MBEDTLS_PRIVATE(Q),
        peerPublicKey,
        peerLength
      );
    }

    if (result == 0) {
      result = mbedtls_ecp_check_pubkey(
        &peerKey.MBEDTLS_PRIVATE(grp),
        &peerKey.MBEDTLS_PRIVATE(Q)
      );
    }

    mbedtls_ecdsa_context context;
    mbedtls_ecdsa_init(&context);

    if (result == 0) {
      result = mbedtls_ecdsa_from_keypair(
        &context,
        &peerKey
      );
    }

    if (result == 0) {
      result = mbedtls_ecdsa_read_signature(
        &context,
        hash,
        hashLength,
        signature,
        signatureLength
      );
    }

    mbedtls_ecdsa_free(&context);
    mbedtls_ecp_keypair_free(&peerKey);

    memset(peerPublicKey, 0, sizeof(peerPublicKey));

    if (result != 0) {
      Serial.println("Peer Signature Verification Failed!");
      return false;
    }

    return true;
  }

  // Initialize identity
  bool begin() {

    if (initialized) {
      return true;
    }

    mbedtls_ecp_keypair_init(&identityKey);
    keyContextInitialized = true;

    Preferences prefs;

    if (!prefs.begin(NVS_NAMESPACE, false)) {

      Serial.println("NVS Open Failed!");

      mbedtls_ecp_keypair_free(&identityKey);
      keyContextInitialized = false;

      return false;
    }

    bool hasPrivate = prefs.isKey(PRIVATE_KEY_ID);
    bool hasPublic  = prefs.isKey(PUBLIC_KEY_ID);

    bool success = false;

    if (!hasPrivate && !hasPublic) {
      success = generateIdentity(prefs);
    }
    else if (hasPrivate && hasPublic) {
      success = loadIdentity(prefs);
    }
    else {
      Serial.println("Incomplete Identity Storage! Pairing Aborted.");
      success = false;
    }

    prefs.end();

    if (!success) {

      mbedtls_ecp_keypair_free(&identityKey);
      keyContextInitialized = false;

      return false;
    }

    initialized = true;

    return true;
  }

  // Get own public key
  bool getPublicKey(
    uint8_t* output,
    size_t outputSize,
    size_t* outputLength
  ) {

    if (!initialized) {
      return false;
    }

    return exportPublicKey(
      output,
      outputSize,
      outputLength
    );
  }

  // Print own public key
  void printPublicKey() {

    if (!initialized) {
      Serial.println("Identity Not Initialized!");
      return;
    }

    uint8_t publicBytes[PUBLIC_KEY_SIZE] = {};
    size_t length = 0;

    if (!exportPublicKey(
          publicBytes,
          sizeof(publicBytes),
          &length)) {
      return;
    }

    Serial.println("ECDSA Identity Public Key (P-256):");

    printHex(publicBytes, length);

    Serial.printf(
      "Public Key Length: %u bytes\n",
      (unsigned int)length
    );

    memset(publicBytes, 0, sizeof(publicBytes));
  }

  // Save trusted peer public key
  bool setTrustedPeerPublicKey(
    const uint8_t* publicKey,
    size_t publicKeyLength
  ) {

    if (!initialized ||
        publicKey == nullptr ||
        publicKeyLength != PUBLIC_KEY_SIZE) {
      return false;
    }

    mbedtls_ecp_group peerGroup;
    mbedtls_ecp_point peerPoint;

    mbedtls_ecp_group_init(&peerGroup);
    mbedtls_ecp_point_init(&peerPoint);

    int result = mbedtls_ecp_group_load(
      &peerGroup,
      MBEDTLS_ECP_DP_SECP256R1
    );

    if (result == 0) {
      result = mbedtls_ecp_point_read_binary(
        &peerGroup,
        &peerPoint,
        publicKey,
        publicKeyLength
      );
    }

    if (result == 0) {
      result = mbedtls_ecp_check_pubkey(
        &peerGroup,
        &peerPoint
      );
    }

    mbedtls_ecp_point_free(&peerPoint);
    mbedtls_ecp_group_free(&peerGroup);

    if (result != 0) {
      Serial.printf(
        "Peer Public Key Invalid: -0x%04X\n",
        -result
      );
      return false;
    }

    Preferences prefs;

    if (!prefs.begin(NVS_NAMESPACE, false)) {
      Serial.println("NVS Open Failed!");
      return false;
    }

    size_t saved = prefs.putBytes(
      PEER_KEY_ID,
      publicKey,
      publicKeyLength
    );

    prefs.end();

    if (saved != PUBLIC_KEY_SIZE) {
      Serial.println("Failed to Save Trusted Peer Key!");
      return false;
    }

    Serial.println("Trusted Peer Public Key Saved!");

    return true;
  }

  // Read trusted peer public key
  bool getTrustedPeerPublicKey(
    uint8_t* output,
    size_t outputSize,
    size_t* outputLength
  ) {

    if (!initialized ||
        output == nullptr ||
        outputLength == nullptr ||
        outputSize < PUBLIC_KEY_SIZE) {
      return false;
    }

    Preferences prefs;

    if (!prefs.begin(NVS_NAMESPACE, true)) {
      return false;
    }

    bool available =
      prefs.getBytesLength(PEER_KEY_ID) == PUBLIC_KEY_SIZE;

    size_t readLength = 0;

    if (available) {
      readLength = prefs.getBytes(
        PEER_KEY_ID,
        output,
        outputSize
      );
    }

    prefs.end();

    if (!available || readLength != PUBLIC_KEY_SIZE) {
      return false;
    }

    *outputLength = readLength;

    return true;
  }

  // Check whether trusted peer key exists
  bool hasTrustedPeer() {

    if (!initialized) {
      return false;
    }

    Preferences prefs;

    if (!prefs.begin(NVS_NAMESPACE, true)) {
      return false;
    }

    bool available =
      prefs.getBytesLength(PEER_KEY_ID) == PUBLIC_KEY_SIZE;

    prefs.end();

    return available;
  }

  // Release identity resources
  void end() {

    initialized = false;

    if (keyContextInitialized) {
      mbedtls_ecp_keypair_free(&identityKey);
      keyContextInitialized = false;
    }
  }
}

#endif
