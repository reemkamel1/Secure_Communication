
#include <Arduino.h>
#include <cstring>

#include "keypad_module.h"
#include "lcd_module.h"
#include "espnow_module.h"
#include "rng_module.h"
#include "ecdh_module.h"
#include "key_manager.h"
#include "ecdsa_module.h"
#include "sha256_module.h"
#include "aes_module.h"
#include "hmac_module.h"
#include "protocol.h"

// ================= MESSAGE DATA =================

char messageBuffer[100] = "";
int messageLength = 0;

// Multi-tap phone keypad state
char lastMultiTapKey = '\0';
uint8_t multiTapIndex = 0;
unsigned long lastMultiTapTime = 0;
const unsigned long MULTITAP_TIMEOUT_MS = 750;

// Automatic secure-session startup
unsigned long nextAutoConnectAttempt = 0;
const unsigned long AUTO_CONNECT_RETRY_MS = 8000;
bool autoConnectIsInitiator = false;

char serialBuffer[180] = "";
int serialLength = 0;
bool serialOverflow = false;

// ================= PUBLIC KEY =================

void printOwnPublicKey() {

  uint8_t publicKey[KeyManager::PUBLIC_KEY_SIZE] = {};
  size_t publicKeyLength = 0;

  if (!KeyManager::getPublicKey(
        publicKey,
        sizeof(publicKey),
        &publicKeyLength)) {

    Serial.println("ERROR: Could not export public key.");
    return;
  }

  Serial.println("\n========== OWN PUBLIC KEY ==========");

  for (size_t i = 0; i < publicKeyLength; i++) {
    Serial.printf("%02X", publicKey[i]);
  }

  Serial.println();

  Serial.printf(
    "Length: %u bytes / %u HEX characters\n",
    (unsigned int)publicKeyLength,
    (unsigned int)(publicKeyLength * 2)
  );

  Serial.println("====================================");

  memset(publicKey, 0, sizeof(publicKey));
}

// ================= MAC ADDRESS =================

void printOwnMACAddress() {

  Serial.println("\n========== OWN MAC ADDRESS ==========");

  ESPNowModule::printBoardMAC();

  Serial.println("=====================================");
}

// ================= HEX UTILITIES =================

int hexCharToValue(char c) {

  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;

  return -1;
}

bool parsePublicKeyHex(
  const char* hex,
  uint8_t* output,
  size_t outputSize
) {

  if (hex == nullptr || output == nullptr) {
    return false;
  }

  const size_t expectedLength =
    KeyManager::PUBLIC_KEY_SIZE * 2;

  if (strlen(hex) != expectedLength ||
      outputSize < KeyManager::PUBLIC_KEY_SIZE) {

    Serial.println("ERROR: Expected exactly 130 HEX characters.");
    return false;
  }

  for (size_t i = 0; i < KeyManager::PUBLIC_KEY_SIZE; i++) {

    int high = hexCharToValue(hex[i * 2]);
    int low = hexCharToValue(hex[i * 2 + 1]);

    if (high < 0 || low < 0) {
      Serial.println("ERROR: Invalid HEX character.");
      return false;
    }

    output[i] = (uint8_t)((high << 4) | low);
  }

  return true;
}

// ================= PUBLIC KEY PAIRING =================

void setTrustedPeerFromSerial(const char* command) {

  const char prefix[] = "SETPEER ";

  if (strncmp(command, prefix, sizeof(prefix) - 1) != 0) {
    Serial.println("Usage: SETPEER <130 HEX characters>");
    return;
  }

  const char* hexKey = command + sizeof(prefix) - 1;

  uint8_t peerPublicKey[KeyManager::PUBLIC_KEY_SIZE] = {};

  if (!parsePublicKeyHex(
        hexKey,
        peerPublicKey,
        sizeof(peerPublicKey))) {
    return;
  }

  Serial.println("Saving trusted peer public key...");

  if (!KeyManager::setTrustedPeerPublicKey(
        peerPublicKey,
        sizeof(peerPublicKey))) {

    Serial.println("PAIRING FAILED!");
    memset(peerPublicKey, 0, sizeof(peerPublicKey));
    return;
  }

  Serial.println("Trusted peer public key saved successfully.");

  memset(peerPublicKey, 0, sizeof(peerPublicKey));
}

// ================= MAC CONFIGURATION =================

void setPeerMACFromSerial(const char* command) {

  const char prefix[] = "SETMAC ";

  if (strncmp(command, prefix, sizeof(prefix) - 1) != 0) {
    Serial.println("Usage: SETMAC XX:XX:XX:XX:XX:XX");
    return;
  }

  const char* macText = command + sizeof(prefix) - 1;

  if (strlen(macText) != 17) {
    Serial.println("ERROR: Invalid MAC address length.");
    return;
  }

  uint8_t newMAC[6] = {};

  if (!ESPNowModule::parseMAC(macText, newMAC)) {
    Serial.println("ERROR: Invalid MAC address.");
    return;
  }

  bool allZero = true;

  for (int i = 0; i < 6; i++) {
    if (newMAC[i] != 0) {
      allZero = false;
      break;
    }
  }

  if (allZero || (newMAC[0] & 0x01)) {
    Serial.println("ERROR: MAC must be a valid unicast address.");
    return;
  }

  if (!ESPNowModule::setPeerMAC(newMAC)) {
    Serial.println("Could not configure peer MAC.");
    return;
  }

  Serial.println("Peer MAC configured and saved.");
}

// ================= SYSTEM STATUS =================

void printSystemStatus() {

  Serial.println("\n========== SYSTEM STATUS ==========");

  Serial.println("ESP-NOW: READY");
  Serial.println("RNG: INITIALIZED");

  Serial.println(
    KeyManager::hasTrustedPeer()
      ? "Trusted Public Key: PROVISIONED"
      : "Trusted Public Key: NOT PROVISIONED"
  );

  Serial.println(
    ESPNowModule::hasPeerMAC()
      ? "Peer MAC: CONFIGURED"
      : "Peer MAC: NOT CONFIGURED"
  );

  if (ESPNowModule::hasPeerMAC()) {

    uint8_t mac[6] = {};

    if (ESPNowModule::getPeerMAC(mac)) {
      Serial.print("Peer Address: ");
      ESPNowModule::printMAC(mac);
      Serial.println();
    }
  }

  Serial.println(Protocol::isEstablished()
    ? "Secure Session: ESTABLISHED"
    : "Secure Session: NOT ESTABLISHED");

  Serial.println("Encrypted Messaging: AES-256-CBC + HMAC-SHA256");

  Serial.println("===================================");
}

// ================= HELP =================

void printHelp() {

  Serial.println("\n========== AVAILABLE COMMANDS ==========");

  Serial.println("SHOWKEY       - Display own public key");
  Serial.println("SHOWMAC       - Display own MAC address");
  Serial.println("SETPEER <HEX> - Save peer public key");
  Serial.println("SETMAC <MAC>  - Save peer MAC address");
  Serial.println("CONNECT       - Start authenticated secure handshake");
  Serial.println("SEND <TEXT>   - Send encrypted message (1-160 bytes)");
  Serial.println("STATUS        - Display system status");
  Serial.println("HELP          - Display this help");

  Serial.println("----------------------------------------");
  Serial.println("Plaintext transmission is disabled; use SEND.");
  Serial.println("========================================");
}

// ================= RNG =================

bool initializeRNG() {

  Serial.println("\nInitializing RNG...");

  if (!RNGModule::begin()) {
    Serial.println("RNG Initialization Failed!");
    return false;
  }

  uint8_t randomBytes[16] = {};

  if (!RNGModule::generateBytes(
        randomBytes,
        sizeof(randomBytes))) {

    Serial.println("RNG Generation Failed!");
    return false;
  }

  memset(randomBytes, 0, sizeof(randomBytes));

  Serial.println("RNG Initialized Successfully!");

  return true;
}

// ================= IDENTITY =================

bool initializeIdentity() {

  Serial.println("\nInitializing ECDSA Identity...");

  if (!KeyManager::begin()) {
    Serial.println("KEY MANAGER INITIALIZATION FAILED!");
    return false;
  }

  Serial.println("ECDSA Identity Ready!");

  if (KeyManager::hasTrustedPeer()) {
    Serial.println("Trusted Public Key Already Provisioned.");
  } else {
    Serial.println("Trusted Public Key Not Provisioned.");
  }

  return true;
}

// ================= TEXT HANDLING =================

bool sendText(const char* message) {

  if (message == nullptr || message[0] == '\0') return false;

  if (Protocol::sendText(message)) {

    LCDModule::showStatus("Encrypted Sent");
    delay(700);
    LCDModule::showInput(messageBuffer, messageLength);

    return true;

  } else {

    LCDModule::showStatus("Send Failed");
    delay(700);
    LCDModule::showInput(messageBuffer, messageLength);

    return false;
  }
}

// ================= KEYPAD =================

void sendKeypadMessage() {

  if (messageLength == 0) {
    return;
  }

  if (sendText(messageBuffer)) {

    messageLength = 0;
    messageBuffer[0] = '\0';

    LCDModule::showInput(messageBuffer, messageLength);
  }
}

// ================= MULTI-TAP KEYPAD =================

void handleMultiTapKey(char key) {

  static const char* groups[10] = {
    " ", ".,?!1", "ABC", "DEF", "GHI",
    "JKL", "MNO", "PQRS", "TUV", "WXYZ"
  };

  if (key < '0' || key > '9') return;

  unsigned long now = millis();

  const char* group = groups[key - '0'];
  size_t groupLength = strlen(group);

  if (key == lastMultiTapKey &&
      messageLength > 0 &&
      now - lastMultiTapTime <= MULTITAP_TIMEOUT_MS) {

    multiTapIndex = (multiTapIndex + 1) % groupLength;

    messageBuffer[messageLength - 1] = group[multiTapIndex];

  } else {

    if (messageLength >= (int)sizeof(messageBuffer) - 1) return;

    multiTapIndex = 0;

    messageBuffer[messageLength++] = group[multiTapIndex];
    messageBuffer[messageLength] = '\0';
  }

  lastMultiTapKey = key;
  lastMultiTapTime = now;

  LCDModule::showInput(messageBuffer, messageLength);
}

// ================= SERIAL COMMANDS =================

void processSerialLine() {

  serialBuffer[serialLength] = '\0';

  if (serialLength == 0) {
    return;
  }

  if (strcmp(serialBuffer, "SHOWKEY") == 0) {

    printOwnPublicKey();

  } else if (strcmp(serialBuffer, "SHOWMAC") == 0) {

    printOwnMACAddress();

  } else if (strncmp(serialBuffer, "SETPEER ", 8) == 0) {

    setTrustedPeerFromSerial(serialBuffer);

  } else if (strncmp(serialBuffer, "SETMAC ", 7) == 0) {

    setPeerMACFromSerial(serialBuffer);

  } else if (strcmp(serialBuffer, "CONNECT") == 0) {

    Protocol::connect();

  } else if (strncmp(serialBuffer, "SEND ", 5) == 0) {

    sendText(serialBuffer + 5);

  } else if (strcmp(serialBuffer, "STATUS") == 0) {

    printSystemStatus();

  } else if (strcmp(serialBuffer, "HELP") == 0) {

    printHelp();

  } else {

    Serial.println("Unknown command. Use SEND <TEXT> or CONNECT.");
  }
}

// ================= SERIAL INPUT =================

void processSerialInput() {

  while (Serial.available() > 0) {

    char incomingChar = Serial.read();

    if (incomingChar == '\r') {
      continue;
    }

    if (incomingChar == '\n') {

      if (serialOverflow) {

        Serial.println("ERROR: Serial input too long!");

      } else if (serialLength > 0) {

        processSerialLine();
      }

      serialLength = 0;
      serialBuffer[0] = '\0';
      serialOverflow = false;

      continue;
    }

    if (incomingChar == '\b' || incomingChar == 127) {

      if (serialLength > 0) {

        serialLength--;
        serialBuffer[serialLength] = '\0';
      }

      continue;
    }

    if (incomingChar >= 32 && incomingChar <= 126) {

      if (serialLength < sizeof(serialBuffer) - 1 &&
          !serialOverflow) {

        serialBuffer[serialLength++] = incomingChar;
        serialBuffer[serialLength] = '\0';

      } else {

        serialOverflow = true;
      }
    }
  }
}

// ================= AUTOMATIC SECURE CONNECTION =================

void configureAutomaticConnection() {

  uint8_t ownMAC[6] = {};
  uint8_t peerMAC[6] = {};

  if (!KeyManager::hasTrustedPeer() ||
      !ESPNowModule::getPeerMAC(peerMAC) ||
      esp_read_mac(ownMAC, ESP_MAC_WIFI_STA) != ESP_OK) {

    Serial.println("Auto-connect skipped: peer key/MAC is not configured.");
    return;
  }

  // Only the board with the lower MAC initiates.
  // This prevents both boards from starting the handshake together.

  int comparison = memcmp(ownMAC, peerMAC, sizeof(ownMAC));

  autoConnectIsInitiator = (comparison < 0);

  if (autoConnectIsInitiator) {

    Serial.println("Auto-connect: this board will initiate the secure session.");

    nextAutoConnectAttempt = millis() + 1500;

  } else {

    Serial.println("Auto-connect: waiting for the other board to initiate.");
  }
}

void processAutomaticConnection() {

  if (!autoConnectIsInitiator || Protocol::isEstablished()) {
    return;
  }

  unsigned long now = millis();

  if ((long)(now - nextAutoConnectAttempt) < 0) {
    return;
  }

  Serial.println("Starting automatic secure handshake...");

  Protocol::connect();

  nextAutoConnectAttempt = now + AUTO_CONNECT_RETRY_MS;
}

// ================= SETUP =================

void setup() {

  Serial.begin(115200);

  delay(500);

  LCDModule::begin();
  KeypadModule::begin();

  Serial.println("\n========================================");
  Serial.println("  SECURE ESP32 COMMUNICATION SYSTEM");
  Serial.println("========================================");

  // 1. ESP-NOW

  Serial.println("\n[1] Initializing ESP-NOW...");

  if (!ESPNowModule::begin()) {

    Serial.println("ESP-NOW Initialization Failed!");

    LCDModule::showStatus("ESP-NOW Failed");

    return;
  }

  printOwnMACAddress();

  // 2. RNG

  Serial.println("\n[2] Initializing RNG...");

  if (!initializeRNG()) {

    Serial.println("System Halted: RNG Failed!");

    LCDModule::showStatus("RNG Failed");

    return;
  }

  // 3. ECDSA identity

  Serial.println("\n[3] Initializing Identity...");

  if (!initializeIdentity()) {

    Serial.println("System Halted: Identity Failed!");

    LCDModule::showStatus("Key Error");

    return;
  }

  // 4. Secure protocol initialization

  if (!Protocol::begin()) {

    Serial.println("Secure protocol initialization failed.");

    LCDModule::showStatus("Protocol Failed");

    return;
  }

  // 5. Startup completed

  Serial.println("\n========================================");
  Serial.println("SYSTEM INITIALIZATION COMPLETED");
  Serial.println("========================================");

  printHelp();

  printOwnPublicKey();

  LCDModule::showInput(messageBuffer, messageLength);

  // Start secure session automatically.
  configureAutomaticConnection();
}

// ================= LOOP =================

void loop() {

  processSerialInput();

  Protocol::process();

  processAutomaticConnection();

  char key = KeypadModule::getKey();

  if (key) {

    if (key == '#') {

      lastMultiTapKey = '\0';

      sendKeypadMessage();

    } else if (key == '*') {

      if (messageLength > 0) {

        messageLength--;

        messageBuffer[messageLength] = '\0';
      }

      lastMultiTapKey = '\0';
      multiTapIndex = 0;

      LCDModule::showInput(messageBuffer, messageLength);

    } else if (key >= '0' && key <= '9') {

      handleMultiTapKey(key);

    } else {

      // A, B, C and D are reserved.
      lastMultiTapKey = '\0';
    }
  }

  // End the current multi-tap character after timeout.

  if (lastMultiTapKey != '\0' &&
      millis() - lastMultiTapTime > MULTITAP_TIMEOUT_MS) {

    lastMultiTapKey = '\0';
    multiTapIndex = 0;
  }
}
