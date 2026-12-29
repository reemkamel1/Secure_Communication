#ifndef SECURE_PROTOCOL_H
#define SECURE_PROTOCOL_H

#include <Arduino.h>
#include <cstring>
#include <esp_random.h>
#include "espnow_module.h"
#include "rng_module.h"
#include "ecdh_module.h"
#include "key_manager.h"
#include "ecdsa_module.h"
#include "sha256_module.h"
#include "aes_module.h"
#include "hmac_module.h"
#include "lcd_module.h"

namespace Protocol {

  static const uint8_t TYPE_HELLO = 1;
  static const uint8_t TYPE_RESPONSE = 2;
  static const uint8_t TYPE_FINISH = 3;
  static const uint8_t TYPE_FINISH_ACK = 4;
  static const uint8_t TYPE_DATA = 5;

  static const size_t SID_LEN = 8;
  static const size_t NONCE_LEN = 16;
  static const size_t EPH_LEN = 66;
  static const size_t HASH_LEN = 32;
  static const size_t MAX_SIG = 80;
  static const size_t MAX_PACKET = 250;
  static const size_t MAX_TEXT = 160;

  enum State : uint8_t {
    IDLE,
    WAIT_RESPONSE,
    WAIT_FINISH,
    ESTABLISHED
  };

  static State state = IDLE;
  static bool initiator = false;

  static uint8_t sid[SID_LEN] = {};
  static uint8_t nonceA[NONCE_LEN] = {};
  static uint8_t nonceB[NONCE_LEN] = {};

  static uint8_t ephA[EPH_LEN] = {};
  static uint8_t ephB[EPH_LEN] = {};

  static uint8_t transcriptHash[HASH_LEN] = {};

  static uint8_t txEnc[32] = {};
  static uint8_t txMac[32] = {};
  static uint8_t rxEnc[32] = {};
  static uint8_t rxMac[32] = {};
  static uint8_t finishKey[32] = {};

  static uint32_t txSequence = 0;
  static uint32_t rxSequence = 0;

  static bool initialized = false;

  // =========================================
  // CLEAR SESSION KEYS
  // =========================================

  static void wipeSessionKeys() {

    memset(txEnc, 0, sizeof(txEnc));
    memset(txMac, 0, sizeof(txMac));

    memset(rxEnc, 0, sizeof(rxEnc));
    memset(rxMac, 0, sizeof(rxMac));

    memset(finishKey, 0, sizeof(finishKey));
  }

  // =========================================
  // RANDOM GENERATION
  // =========================================

  static bool randomBytes(uint8_t* p, size_t n) {

    if (p == nullptr || n == 0) {
      return false;
    }

    esp_fill_random(p, n);

    return true;
  }

  // =========================================
  // PRINT DATA AS HEX
  // =========================================

  static void printHex(const uint8_t* data, size_t length) {

    if (data == nullptr) return;

    for (size_t i = 0; i < length; i++) {

      if (data[i] < 0x10) {
        Serial.print('0');
      }

      Serial.print(data[i], HEX);
    }

    Serial.println();
  }

  // =========================================
  // TRANSCRIPT HASH
  // =========================================

  static bool makeTranscriptHash() {

    uint8_t transcript[
      4 + SID_LEN + NONCE_LEN * 2 + EPH_LEN * 2
    ];

    size_t n = 0;

    memcpy(transcript + n, "SCP1", 4);
    n += 4;

    memcpy(transcript + n, sid, SID_LEN);
    n += SID_LEN;

    memcpy(transcript + n, nonceA, NONCE_LEN);
    n += NONCE_LEN;

    memcpy(transcript + n, nonceB, NONCE_LEN);
    n += NONCE_LEN;

    memcpy(transcript + n, ephA, EPH_LEN);
    n += EPH_LEN;

    memcpy(transcript + n, ephB, EPH_LEN);
    n += EPH_LEN;

    bool ok = SHA256Module::hashData(
      transcript,
      n,
      transcriptHash
    );

    memset(transcript, 0, sizeof(transcript));

    return ok;
  }

  // =========================================
  // DERIVE SESSION KEYS
  // =========================================

  static bool deriveSessionKeys(
    const uint8_t* peerEph,
    size_t peerEphLen
  ) {

    uint8_t shared[32] = {};
    size_t sharedLen = 0;

    if (!ECDHModule::computeSharedSecret(
          peerEph,
          peerEphLen,
          shared,
          sizeof(shared),
          &sharedLen)) {

      return false;
    }

    ECDHModule::end();

    if (!makeTranscriptHash()) {

      memset(shared, 0, sizeof(shared));
      return false;
    }

    uint8_t material[160] = {};

    const uint8_t info[] = {
      'S','C','P','1',' ',
      's','e','s','s','i','o','n',' ',
      'k','e','y','s'
    };

    bool ok = SHA256Module::deriveKey(
      shared,
      sharedLen,
      transcriptHash,
      sizeof(transcriptHash),
      info,
      sizeof(info),
      material,
      sizeof(material)
    );

    memset(shared, 0, sizeof(shared));

    if (!ok) {

      memset(material, 0, sizeof(material));
      return false;
    }

    if (initiator) {

      memcpy(txEnc, material, 32);
      memcpy(txMac, material + 32, 32);

      memcpy(rxEnc, material + 64, 32);
      memcpy(rxMac, material + 96, 32);

    } else {

      memcpy(rxEnc, material, 32);
      memcpy(rxMac, material + 32, 32);

      memcpy(txEnc, material + 64, 32);
      memcpy(txMac, material + 96, 32);
    }

    memcpy(finishKey, material + 128, 32);

    memset(material, 0, sizeof(material));

    txSequence = 0;
    rxSequence = 0;

    return true;
  }

  // =========================================
  // SEND CONTROL PACKET
  // =========================================

  static bool sendControl(
    uint8_t type,
    const uint8_t* payload,
    size_t length
  ) {

    uint8_t packet[MAX_PACKET] = {};

    if (length + 1 > sizeof(packet)) {
      return false;
    }

    packet[0] = type;

    if (length > 0) {
      memcpy(packet + 1, payload, length);
    }

    return ESPNowModule::sendPacket(
      packet,
      length + 1
    );
  }

  // =========================================
  // INITIATOR: SEND HELLO
  // =========================================

  static bool sendHello() {

    if (!KeyManager::hasTrustedPeer() ||
        !ESPNowModule::hasPeerMAC()) {

      Serial.println(
        "CONNECT FAILED: peer key or MAC is missing."
      );

      return false;
    }

    wipeSessionKeys();

    state = IDLE;
    initiator = true;

    if (!ECDHModule::begin() ||
        !ECDHModule::generateKeyPair()) {

      return false;
    }

    size_t ephLen = 0;

    if (!ECDHModule::getPublicKey(
          ephA,
          sizeof(ephA),
          &ephLen) ||
        ephLen != EPH_LEN) {

      ECDHModule::end();
      return false;
    }

    if (!randomBytes(sid, sizeof(sid)) ||
        !randomBytes(nonceA, sizeof(nonceA))) {

      ECDHModule::end();
      return false;
    }

    uint8_t signedData[
      4 + SID_LEN + NONCE_LEN + EPH_LEN
    ] = {};

    size_t n = 0;

    memcpy(signedData + n, "HEL1", 4);
    n += 4;

    memcpy(signedData + n, sid, SID_LEN);
    n += SID_LEN;

    memcpy(signedData + n, nonceA, NONCE_LEN);
    n += NONCE_LEN;

    memcpy(signedData + n, ephA, EPH_LEN);
    n += EPH_LEN;

    uint8_t sig[MAX_SIG] = {};
    size_t sigLen = 0;

    if (!ECDSAModule::signData(
          signedData,
          n,
          sig,
          sizeof(sig),
          &sigLen) ||
        sigLen == 0 ||
        sigLen > MAX_SIG) {

      ECDHModule::end();
      return false;
    }

    uint8_t body[
      SID_LEN + NONCE_LEN + EPH_LEN + 1 + MAX_SIG
    ] = {};

    size_t b = 0;

    memcpy(body + b, sid, SID_LEN);
    b += SID_LEN;

    memcpy(body + b, nonceA, NONCE_LEN);
    b += NONCE_LEN;

    memcpy(body + b, ephA, EPH_LEN);
    b += EPH_LEN;

    body[b++] = (uint8_t)sigLen;

    memcpy(body + b, sig, sigLen);
    b += sigLen;

    bool ok = sendControl(
      TYPE_HELLO,
      body,
      b
    );

    memset(sig, 0, sizeof(sig));
    memset(signedData, 0, sizeof(signedData));

    if (ok) {

      state = WAIT_RESPONSE;

      Serial.println(
        "CONNECT: HELLO sent; waiting for peer authentication."
      );

    } else {

      ECDHModule::end();
    }

    return ok;
  }

  // =========================================
  // RESPONDER: HANDLE HELLO
  // =========================================

  static bool handleHello(
    const uint8_t* p,
    size_t len
  ) {

    const size_t fixed =
      SID_LEN + NONCE_LEN + EPH_LEN + 1;

    if (p == nullptr || len < fixed + 8) {
      return false;
    }

    size_t sigLen =
      p[SID_LEN + NONCE_LEN + EPH_LEN];

    if (sigLen == 0 ||
        sigLen > MAX_SIG ||
        len != fixed + sigLen) {

      return false;
    }

    memcpy(sid, p, SID_LEN);

    memcpy(
      nonceA,
      p + SID_LEN,
      NONCE_LEN
    );

    memcpy(
      ephA,
      p + SID_LEN + NONCE_LEN,
      EPH_LEN
    );

    uint8_t signedData[
      4 + SID_LEN + NONCE_LEN + EPH_LEN
    ] = {};

    size_t n = 0;

    memcpy(signedData + n, "HEL1", 4);
    n += 4;

    memcpy(signedData + n, sid, SID_LEN);
    n += SID_LEN;

    memcpy(signedData + n, nonceA, NONCE_LEN);
    n += NONCE_LEN;

    memcpy(signedData + n, ephA, EPH_LEN);
    n += EPH_LEN;

    if (!ECDSAModule::verifyData(
          signedData,
          n,
          p + fixed,
          sigLen)) {

      Serial.println(
        "Handshake rejected: HELLO signature invalid."
      );

      return false;
    }

    memset(signedData, 0, sizeof(signedData));

    wipeSessionKeys();

    initiator = false;

    if (!ECDHModule::begin() ||
        !ECDHModule::generateKeyPair()) {

      return false;
    }

    size_t ephLen = 0;

    if (!ECDHModule::getPublicKey(
          ephB,
          sizeof(ephB),
          &ephLen) ||
        ephLen != EPH_LEN) {

      ECDHModule::end();
      return false;
    }

    if (!randomBytes(nonceB, sizeof(nonceB))) {

      ECDHModule::end();
      return false;
    }

    if (!deriveSessionKeys(ephA, EPH_LEN)) {

      ECDHModule::end();
      return false;
    }

    uint8_t signedResponse[
      4 + SID_LEN + NONCE_LEN * 2 + EPH_LEN * 2
    ] = {};

    n = 0;

    memcpy(signedResponse + n, "RSP1", 4);
    n += 4;

    memcpy(signedResponse + n, sid, SID_LEN);
    n += SID_LEN;

    memcpy(signedResponse + n, nonceA, NONCE_LEN);
    n += NONCE_LEN;

    memcpy(signedResponse + n, nonceB, NONCE_LEN);
    n += NONCE_LEN;

    memcpy(signedResponse + n, ephA, EPH_LEN);
    n += EPH_LEN;

    memcpy(signedResponse + n, ephB, EPH_LEN);
    n += EPH_LEN;

    uint8_t sig[MAX_SIG] = {};
    size_t responseSigLen = 0;

    if (!ECDSAModule::signData(
          signedResponse,
          n,
          sig,
          sizeof(sig),
          &responseSigLen) ||
        responseSigLen == 0 ||
        responseSigLen > MAX_SIG) {

      return false;
    }

    uint8_t body[
      SID_LEN + NONCE_LEN * 2 + EPH_LEN + 1 + MAX_SIG
    ] = {};

    size_t b = 0;

    memcpy(body + b, sid, SID_LEN);
    b += SID_LEN;

    memcpy(body + b, nonceA, NONCE_LEN);
    b += NONCE_LEN;

    memcpy(body + b, nonceB, NONCE_LEN);
    b += NONCE_LEN;

    memcpy(body + b, ephB, EPH_LEN);
    b += EPH_LEN;

    body[b++] = (uint8_t)responseSigLen;

    memcpy(body + b, sig, responseSigLen);
    b += responseSigLen;

    bool ok = sendControl(
      TYPE_RESPONSE,
      body,
      b
    );

    memset(sig, 0, sizeof(sig));
    memset(signedResponse, 0, sizeof(signedResponse));

    if (ok) {

      state = WAIT_FINISH;

      Serial.println(
        "Handshake: authenticated HELLO; RESPONSE sent."
      );
    }

    return ok;
  }

  // =========================================
  // INITIATOR: HANDLE RESPONSE
  // =========================================

  static bool handleResponse(
    const uint8_t* p,
    size_t len
  ) {

    const size_t fixed =
      SID_LEN + NONCE_LEN * 2 + EPH_LEN + 1;

    if (p == nullptr ||
        state != WAIT_RESPONSE ||
        len < fixed + 8) {

      return false;
    }

    size_t sigLen =
      p[SID_LEN + NONCE_LEN * 2 + EPH_LEN];

    if (sigLen == 0 ||
        sigLen > MAX_SIG ||
        len != fixed + sigLen) {

      return false;
    }

    if (memcmp(p, sid, SID_LEN) != 0 ||
        memcmp(
          p + SID_LEN,
          nonceA,
          NONCE_LEN
        ) != 0) {

      return false;
    }

    memcpy(
      nonceB,
      p + SID_LEN + NONCE_LEN,
      NONCE_LEN
    );

    memcpy(
      ephB,
      p + SID_LEN + NONCE_LEN * 2,
      EPH_LEN
    );

    uint8_t signedResponse[
      4 + SID_LEN + NONCE_LEN * 2 + EPH_LEN * 2
    ] = {};

    size_t n = 0;

    memcpy(signedResponse + n, "RSP1", 4);
    n += 4;

    memcpy(signedResponse + n, sid, SID_LEN);
    n += SID_LEN;

    memcpy(signedResponse + n, nonceA, NONCE_LEN);
    n += NONCE_LEN;

    memcpy(signedResponse + n, nonceB, NONCE_LEN);
    n += NONCE_LEN;

    memcpy(signedResponse + n, ephA, EPH_LEN);
    n += EPH_LEN;

    memcpy(signedResponse + n, ephB, EPH_LEN);
    n += EPH_LEN;

    if (!ECDSAModule::verifyData(
          signedResponse,
          n,
          p + fixed,
          sigLen)) {

      Serial.println(
        "Handshake rejected: RESPONSE signature invalid."
      );

      return false;
    }

    if (!deriveSessionKeys(ephB, EPH_LEN)) {
      return false;
    }

    uint8_t finishData[4 + HASH_LEN] = {};

    memcpy(finishData, "FIN1", 4);

    memcpy(
      finishData + 4,
      transcriptHash,
      HASH_LEN
    );

    uint8_t mac[32] = {};

    if (!HMACModule::calculate(
          finishKey,
          32,
          finishData,
          sizeof(finishData),
          mac)) {

      return false;
    }

    uint8_t body[SID_LEN + 32] = {};

    memcpy(body, sid, SID_LEN);
    memcpy(body + SID_LEN, mac, 32);

    bool ok = sendControl(
      TYPE_FINISH,
      body,
      sizeof(body)
    );

    memset(mac, 0, sizeof(mac));
    memset(signedResponse, 0, sizeof(signedResponse));

    if (ok) {

      state = WAIT_FINISH;

      Serial.println(
        "Handshake: peer identity verified; key confirmation sent."
      );
    }

    return ok;
  }

  // =========================================
  // RESPONDER: HANDLE FINISH
  // =========================================

  static bool handleFinish(
    const uint8_t* p,
    size_t len
  ) {

    if (p == nullptr ||
        initiator ||
        state != WAIT_FINISH ||
        len != SID_LEN + 32 ||
        memcmp(p, sid, SID_LEN) != 0) {

      return false;
    }

    uint8_t data[4 + HASH_LEN] = {};

    memcpy(data, "FIN1", 4);

    memcpy(
      data + 4,
      transcriptHash,
      HASH_LEN
    );

    if (!HMACModule::authenticate(
          finishKey,
          32,
          data,
          sizeof(data),
          p + SID_LEN,
          32)) {

      Serial.println(
        "Handshake failed: FINISH MAC invalid."
      );

      return false;
    }

    uint8_t ackData[4 + HASH_LEN] = {};

    memcpy(ackData, "ACK1", 4);

    memcpy(
      ackData + 4,
      transcriptHash,
      HASH_LEN
    );

    uint8_t mac[32] = {};

    if (!HMACModule::calculate(
          finishKey,
          32,
          ackData,
          sizeof(ackData),
          mac)) {

      return false;
    }

    uint8_t body[SID_LEN + 32] = {};

    memcpy(body, sid, SID_LEN);
    memcpy(body + SID_LEN, mac, 32);

    bool ok = sendControl(
      TYPE_FINISH_ACK,
      body,
      sizeof(body)
    );

    memset(mac, 0, sizeof(mac));

    if (ok) {

      state = ESTABLISHED;

      Serial.println(
        "SECURE SESSION ESTABLISHED (responder)."
      );
    }

    return ok;
  }

  // =========================================
  // INITIATOR: HANDLE FINISH ACK
  // =========================================

  static bool handleFinishAck(
    const uint8_t* p,
    size_t len
  ) {

    if (p == nullptr ||
        !initiator ||
        state != WAIT_FINISH ||
        len != SID_LEN + 32 ||
        memcmp(p, sid, SID_LEN) != 0) {

      return false;
    }

    uint8_t data[4 + HASH_LEN] = {};

    memcpy(data, "ACK1", 4);

    memcpy(
      data + 4,
      transcriptHash,
      HASH_LEN
    );

    if (!HMACModule::authenticate(
          finishKey,
          32,
          data,
          sizeof(data),
          p + SID_LEN,
          32)) {

      return false;
    }

    state = ESTABLISHED;

    Serial.println(
      "SECURE SESSION ESTABLISHED (initiator)."
    );

    return true;
  }

  // =========================================
  // SEND ENCRYPTED MESSAGE
  // =========================================

  static bool sendText(const char* text) {

    if (state != ESTABLISHED || text == nullptr) {

      Serial.println(
        "No secure session. Type CONNECT first."
      );

      return false;
    }

    size_t plainLen = strlen(text);

    if (plainLen == 0 || plainLen > MAX_TEXT) {

      Serial.println(
        "Message must be 1-160 bytes."
      );

      return false;
    }

    Serial.println();
    Serial.println("========== SENDING MESSAGE ==========");

    LCDModule::showTextPages("Plaintext:", text, plainLen, 1500);

    Serial.print("[PLAINTEXT] ");
    Serial.write((const uint8_t*)text, plainLen);
    Serial.println();

    Serial.print("[PLAINTEXT LENGTH] ");
    Serial.print(plainLen);
    Serial.println(" bytes");

    uint8_t packet[240] = {};

    size_t pos = 0;

    packet[pos++] = TYPE_DATA;

    memcpy(packet + pos, sid, SID_LEN);
    pos += SID_LEN;

    uint32_t seq = ++txSequence;

    packet[pos++] = (uint8_t)(seq >> 24);
    packet[pos++] = (uint8_t)(seq >> 16);
    packet[pos++] = (uint8_t)(seq >> 8);
    packet[pos++] = (uint8_t)seq;

    uint8_t iv[16] = {};

    if (!randomBytes(iv, sizeof(iv))) {
      return false;
    }

    memcpy(packet + pos, iv, 16);
    pos += 16;

    size_t cipherLen = 0;

    if (!AESModule::encrypt(
          txEnc,
          iv,
          (const uint8_t*)text,
          plainLen,
          packet + pos + 2,
          sizeof(packet) - pos - 34,
          &cipherLen)) {

      Serial.println("[ERROR] Encryption failed.");
      return false;
    }

    if (cipherLen == 0 || cipherLen > 176) {

      Serial.println("[ERROR] Invalid ciphertext length.");
      return false;
    }

    packet[pos++] = (uint8_t)(cipherLen >> 8);
    packet[pos++] = (uint8_t)cipherLen;

    Serial.println("[CIPHERTEXT - HEX]");
    printHex(packet + pos, cipherLen);

    Serial.print("[CIPHERTEXT LENGTH] ");
    Serial.print(cipherLen);
    Serial.println(" bytes");

    Serial.println("[IV - HEX]");
    printHex(iv, sizeof(iv));

    LCDModule::showHexPages("Ciphertext:", packet + pos, cipherLen, 1500);
    LCDModule::showHexPages("IV:", iv, sizeof(iv), 1500);

    pos += cipherLen;

    if (!HMACModule::calculate(
          txMac,
          32,
          packet,
          pos,
          packet + pos)) {

      Serial.println("[ERROR] HMAC generation failed.");
      memset(iv, 0, sizeof(iv));
      return false;
    }

    pos += 32;

    bool ok = ESPNowModule::sendPacket(
      packet,
      pos
    );

    if (ok) {

      Serial.println("[HMAC] Generated.");
      Serial.println("[STATUS] Encrypted packet sent.");

    } else {

      Serial.println("[ERROR] Packet transmission failed.");
    }

    Serial.println("====================================");

    memset(iv, 0, sizeof(iv));

    return ok;
  }

  // =========================================
  // RECEIVE ENCRYPTED MESSAGE
  // =========================================

  static bool handleData(
    const uint8_t* p,
    size_t len
  ) {

    if (p == nullptr ||
        state != ESTABLISHED ||
        len < 1 + SID_LEN + 4 + 16 + 2 + 16 + 32 ||
        memcmp(p + 1, sid, SID_LEN) != 0) {

      return false;
    }

    size_t pos = 1 + SID_LEN;

    uint32_t seq =
      ((uint32_t)p[pos] << 24) |
      ((uint32_t)p[pos + 1] << 16) |
      ((uint32_t)p[pos + 2] << 8) |
      ((uint32_t)p[pos + 3]);

    pos += 4;

    if (seq <= rxSequence) {

      Serial.println(
        "Rejected replayed/out-of-order packet."
      );

      return false;
    }

    const uint8_t* iv = p + pos;

    pos += 16;

    size_t cipherLen =
      ((size_t)p[pos] << 8) |
      (size_t)p[pos + 1];

    pos += 2;

    if (cipherLen == 0 ||
        cipherLen > 176 ||
        cipherLen % 16 != 0 ||
        len != pos + cipherLen + 32) {

      Serial.println("[ERROR] Invalid packet format.");
      return false;
    }

    // Authenticate BEFORE decryption.

    if (!HMACModule::authenticate(
          rxMac,
          32,
          p,
          pos + cipherLen,
          p + pos + cipherLen,
          32)) {

      Serial.println();
      Serial.println("========== MESSAGE REJECTED ==========");
      Serial.println("[ERROR] HMAC verification FAILED.");
      Serial.println("[STATUS] Modified or unauthenticated packet.");
      LCDModule::showStatus("HMAC INVALID");
      Serial.println("======================================");

      return false;
    }

    Serial.println();
    Serial.println("========== RECEIVED MESSAGE ==========");

    Serial.println("[HMAC] VALID.");

    Serial.println("[RECEIVED CIPHERTEXT - HEX]");
    printHex(p + pos, cipherLen);

    Serial.print("[CIPHERTEXT LENGTH] ");
    Serial.print(cipherLen);
    Serial.println(" bytes");

    Serial.println("[IV - HEX]");
    printHex(iv, 16);

    LCDModule::showHexPages("RX Ciphertext:", p + pos, cipherLen, 1500);
    LCDModule::showHexPages("RX IV:", iv, 16, 1500);

    uint8_t plain[176] = {};
    size_t plainLen = 0;

    if (!AESModule::decrypt(
          rxEnc,
          iv,
          p + pos,
          cipherLen,
          plain,
          sizeof(plain),
          &plainLen)) {

      Serial.println("[ERROR] Decryption failed.");

      memset(plain, 0, sizeof(plain));
      return false;
    }

    rxSequence = seq;

    Serial.println("[DECRYPTED PLAINTEXT]");

    Serial.write(plain, plainLen);
    Serial.println();

    LCDModule::showTextPages("Decrypted:", (const char*)plain, plainLen, 1500);

    Serial.print("[PLAINTEXT LENGTH] ");
    Serial.print(plainLen);
    Serial.println(" bytes");

    Serial.println("[STATUS] Message received successfully.");
    Serial.println("======================================");

    memset(plain, 0, sizeof(plain));

    return true;
  }

  // =========================================
  // INITIALIZATION
  // =========================================

  inline bool begin() {

    initialized = true;
    state = IDLE;

    return true;
  }

  // =========================================
  // CONNECT
  // =========================================

  inline bool connect() {

    if (!initialized) {
      begin();
    }

    return sendHello();
  }

  // =========================================
  // SESSION STATUS
  // =========================================

  inline bool isEstablished() {

    return state == ESTABLISHED;
  }

  // =========================================
  // PROCESS INCOMING PACKETS
  // =========================================

  inline void process() {

    uint8_t packet[250] = {};
    uint8_t source[6] = {};

    size_t length = 0;

    if (!ESPNowModule::getPacket(
          packet,
          sizeof(packet),
          &length,
          source)) {

      return;
    }

    if (length < 1) {
      return;
    }

    switch (packet[0]) {

      case TYPE_HELLO:
        handleHello(packet + 1, length - 1);
        break;

      case TYPE_RESPONSE:
        handleResponse(packet + 1, length - 1);
        break;

      case TYPE_FINISH:
        handleFinish(packet + 1, length - 1);
        break;

      case TYPE_FINISH_ACK:
        handleFinishAck(packet + 1, length - 1);
        break;

      case TYPE_DATA:
        handleData(packet, length);
        break;

      default:
        break;
    }

    memset(packet, 0, sizeof(packet));
  }

}

#endif
