
#ifndef ESPNOW_MODULE_H
#define ESPNOW_MODULE_H

#include <Arduino.h>
#include <WiFi.h>
#include <esp_now.h>
#include <esp_mac.h>
#include <Preferences.h>
#include <cstring>

namespace ESPNowModule {

  static const size_t MAX_PACKET_SIZE = 250;

  // ================= PACKET STORAGE =================

  static const size_t RX_QUEUE_DEPTH = 4;
  uint8_t rxQueue[RX_QUEUE_DEPTH][MAX_PACKET_SIZE] = {};
  size_t rxLengths[RX_QUEUE_DEPTH] = {};
  uint8_t rxSources[RX_QUEUE_DEPTH][6] = {};
  volatile uint8_t rxHead = 0;
  volatile uint8_t rxTail = 0;
  volatile uint8_t rxCount = 0;
  volatile uint32_t rxDropped = 0;
  portMUX_TYPE packetMux = portMUX_INITIALIZER_UNLOCKED;

  bool ready = false;
  bool peerConfigured = false;

  uint8_t peerMAC[6] = {};

  Preferences preferences;


  // ================= MAC UTILITIES =================

  void printMAC(const uint8_t* mac) {

    if (mac == nullptr) return;

    Serial.printf(
      "%02X:%02X:%02X:%02X:%02X:%02X",
      mac[0], mac[1], mac[2],
      mac[3], mac[4], mac[5]
    );
  }


  bool parseMAC(
    const char* input,
    uint8_t* output
  ) {

    if (input == nullptr || output == nullptr) {
      return false;
    }

    unsigned int values[6];

    int count = sscanf(
      input,
      "%x:%x:%x:%x:%x:%x",
      &values[0],
      &values[1],
      &values[2],
      &values[3],
      &values[4],
      &values[5]
    );

    if (count != 6) return false;

    for (int i = 0; i < 6; i++) {

      if (values[i] > 255) return false;

      output[i] = (uint8_t)values[i];
    }

    return true;
  }


  void printBoardMAC() {

    uint8_t macAddress[6] = {};

    esp_err_t result = esp_read_mac(
      macAddress,
      ESP_MAC_WIFI_STA
    );

    if (result == ESP_OK) {

      Serial.print("Board MAC: ");
      printMAC(macAddress);
      Serial.println();

    } else {

      Serial.printf(
        "MAC Read Failed! Error: %d\n",
        result
      );
    }
  }


  // ================= PEER MANAGEMENT =================

  bool addPeer(const uint8_t* mac) {

    if (mac == nullptr || !ready) {
      return false;
    }

    if (esp_now_is_peer_exist(mac)) {
      return true;
    }

    esp_now_peer_info_t peerInfo = {};

    memcpy(peerInfo.peer_addr, mac, 6);

    peerInfo.channel = 0;
    peerInfo.ifidx = WIFI_IF_STA;

    // Application-level encryption will be implemented
    // by our own authenticated cryptographic protocol.
    peerInfo.encrypt = false;

    esp_err_t result = esp_now_add_peer(&peerInfo);

    if (result != ESP_OK) {

      Serial.printf(
        "Add Peer Failed: %d\n",
        result
      );

      return false;
    }

    return true;
  }


  bool setPeerMAC(const uint8_t* mac) {

    if (mac == nullptr || !ready) {
      return false;
    }

    uint8_t localMAC[6] = {};

    if (esp_read_mac(localMAC, ESP_MAC_WIFI_STA) != ESP_OK) {
      return false;
    }

    if (memcmp(localMAC, mac, 6) == 0) {

      Serial.println("ERROR: Cannot use own MAC as peer.");

      return false;
    }

    if (!addPeer(mac)) {
      return false;
    }

    size_t written = preferences.putBytes(
      "peer_mac",
      mac,
      6
    );

    if (written != 6) {

      Serial.println("ERROR: Could not save peer MAC.");

      esp_now_del_peer(mac);

      return false;
    }

    memcpy(peerMAC, mac, 6);

    peerConfigured = true;

    Serial.print("Trusted Peer MAC: ");

    printMAC(peerMAC);

    Serial.println();

    return true;
  }


  bool hasPeerMAC() {

    return peerConfigured;
  }


  bool getPeerMAC(uint8_t* output) {

    if (output == nullptr || !peerConfigured) {
      return false;
    }

    memcpy(output, peerMAC, 6);

    return true;
  }


  // ================= RECEIVE CALLBACK =================

  void onDataReceive(
    const esp_now_recv_info_t* info,
    const uint8_t* data,
    int len
  ) {

    if (info == nullptr ||
        data == nullptr ||
        len <= 0 ||
        len > (int)MAX_PACKET_SIZE) {

      return;
    }

    // Only accept packets from the configured peer.
    if (!peerConfigured) {
      return;
    }

    if (memcmp(info->src_addr, peerMAC, 6) != 0) {
      return;
    }

    portENTER_CRITICAL(&packetMux);

    if (rxCount >= RX_QUEUE_DEPTH) {
      rxDropped++;
    } else {
      memcpy(rxQueue[rxHead], data, (size_t)len);
      rxLengths[rxHead] = (size_t)len;
      memcpy(rxSources[rxHead], info->src_addr, 6);
      rxHead = (uint8_t)((rxHead + 1) % RX_QUEUE_DEPTH);
      rxCount++;
    }

    portEXIT_CRITICAL(&packetMux);
  }


  // ================= INITIALIZATION =================

  bool begin() {

    WiFi.mode(WIFI_STA);

    WiFi.disconnect();

    printBoardMAC();

    if (esp_now_init() != ESP_OK) {

      Serial.println("ESP-NOW Init Failed!");

      return false;
    }

    ready = true;

    esp_now_register_recv_cb(onDataReceive);

    if (!preferences.begin("secure_comm", false)) {

      Serial.println("NVS Preferences Initialization Failed!");

      return false;
    }

    size_t storedLength = preferences.getBytesLength(
      "peer_mac"
    );

    if (storedLength == 6) {

      size_t readLength = preferences.getBytes(
        "peer_mac",
        peerMAC,
        6
      );

      if (readLength == 6 && addPeer(peerMAC)) {

        peerConfigured = true;

        Serial.print("Saved Peer MAC Loaded: ");

        printMAC(peerMAC);

        Serial.println();

      } else {

        Serial.println("Saved Peer MAC Could Not Be Loaded.");

      }

    } else {

      Serial.println("Peer MAC Not Configured Yet.");

    }

    Serial.println("ESP-NOW Binary Transport Ready!");

    return true;
  }


  // ================= BINARY TRANSMISSION =================

  bool sendPacket(
    const uint8_t* packet,
    size_t packetLength
  ) {

    if (!ready ||
        !peerConfigured ||
        packet == nullptr ||
        packetLength == 0 ||
        packetLength > MAX_PACKET_SIZE) {

      Serial.println("Packet Send Rejected.");

      return false;
    }

    esp_err_t result = esp_now_send(
      peerMAC,
      packet,
      packetLength
    );

    if (result != ESP_OK) {

      Serial.printf(
        "ESP-NOW Send Failed: %d\n",
        result
      );

      return false;
    }

    return true;
  }


  // ================= BINARY RECEPTION =================

  bool getPacket(
    uint8_t* output,
    size_t outputCapacity,
    size_t* outputLength,
    uint8_t* sourceMAC
  ) {
    if (output == nullptr || outputLength == nullptr || sourceMAC == nullptr) return false;

    bool available = false;
    portENTER_CRITICAL(&packetMux);
    if (rxCount > 0) {
      size_t packetLength = rxLengths[rxTail];
      if (packetLength <= outputCapacity) {
        memcpy(output, rxQueue[rxTail], packetLength);
        memcpy(sourceMAC, rxSources[rxTail], 6);
        *outputLength = packetLength;
        available = true;
      }
      memset(rxQueue[rxTail], 0, MAX_PACKET_SIZE);
      memset(rxSources[rxTail], 0, 6);
      rxLengths[rxTail] = 0;
      rxTail = (uint8_t)((rxTail + 1) % RX_QUEUE_DEPTH);
      rxCount--;
    }
    portEXIT_CRITICAL(&packetMux);
    return available;
  }

  // ================= LEGACY TEXT API =================

  // Plaintext messaging is intentionally disabled.
  // All application messages must use sendPacket()
  // through the authenticated secure protocol.

  bool sendMessage(const char* message) {

    (void)message;

    Serial.println(
      "Plaintext transmission disabled. Use secure protocol."
    );

    return false;
  }


  bool getMessage(
    char* destination,
    size_t destinationSize
  ) {

    (void)destination;
    (void)destinationSize;

    return false;
  }

}

#endif
