# Secure Message Exchange Between Two ESP32 Boards

A secure wireless communication system that enables two ESP32 boards to
exchange encrypted text messages over ESP-NOW. The project implements
application-layer security using cryptographic algorithms to provide
confidentiality, integrity, authentication, and replay protection.

## Project Overview

This project establishes a secure communication channel between two
ESP32 boards. Each board can act as both a transmitter and a receiver.

Messages can be entered through a 4×4 keypad or the Serial Monitor. The
encrypted communication process takes place in the background, while a
16×2 I2C LCD displays messages and communication status.

ESP-NOW is used as the wireless transport layer, while cryptographic
protection is implemented at the application layer.

## Key Features

-   Secure wireless communication using ESP-NOW.
-   Mutual authentication between the two ESP32 boards.
-   Elliptic-Curve Diffie-Hellman (ECDH) key agreement.
-   ECDSA digital signatures for identity authentication.
-   HKDF-SHA256 for session key derivation.
-   AES-256-CBC for message encryption.
-   HMAC-SHA256 for message integrity and authentication.
-   Encrypt-then-MAC message protection.
-   Replay protection using session IDs and sequence numbers.
-   Hardware random number generation.
-   Keypad-based text input.
-   LCD display for messages and system status.
-   Serial Monitor commands for configuration and testing.

## Hardware Components

  Component                    Quantity
  -------------------------- ----------
  ESP32 Development Board             2
  4×4 Matrix Keypad                   2
  16×2 LCD with I2C Module            2

### Pin Configuration

**Keypad** - Rows: GPIO 32, 33, 25, 26 - Columns: GPIO 27, 18, 19, 23

**LCD (I2C)** - SDA: GPIO 21 - SCL: GPIO 22 - I2C Address: `0x27`

The same hardware configuration is used on both ESP32 boards.

## Cryptographic Architecture

  Algorithm      Purpose
  -------------- ------------------------------------------------
  ECDH (P-256)   Shared-secret agreement
  ECDSA          Digital signatures and identity authentication
  SHA-256        Cryptographic hashing
  HKDF-SHA256    Session key derivation
  AES-256-CBC    Message confidentiality
  HMAC-SHA256    Message integrity and authentication

### Secure Communication Process

1.  **Identity Provisioning:** Each board is configured with its own
    identity key pair and the trusted peer's public key.
2.  **Authenticated Handshake:** The boards exchange signed ephemeral
    ECDH public keys and verify each other's identities.
3.  **Session Key Derivation:** Both boards derive session keys from the
    shared secret using HKDF-SHA256.
4.  **Message Encryption:** The sender encrypts plaintext using
    AES-256-CBC with an initialization vector (IV).
5.  **Message Authentication:** HMAC-SHA256 authenticates the packet
    data.
6.  **Secure Reception:** The receiver verifies the HMAC before
    decryption, checks the sequence number, and then decrypts the
    message.

## Software Architecture

The firmware is organized into modular files. The following is the
intended module breakdown; update filenames if your repository uses
different names.

-   `Secure_Communication.ino` -- Main application and system
    initialization.
-   `keypad_module.h` -- Keypad scanning and text input.
-   `lcd_module.h` -- LCD display management.
-   `espnow_module.h` -- Wireless communication.
-   `rng_module.h` -- Hardware random number generation.
-   `key_manager.h` -- Identity key generation and management.
-   `ecdh_module.h` -- ECDH key agreement.
-   `ecdsa_module.h` -- Digital signatures.
-   `sha256_module.h` -- SHA-256 and HKDF operations.
-   `aes_module.h` -- AES-256-CBC encryption and decryption.
-   `hmac_module.h` -- HMAC-SHA256 authentication.
-   `protocol.h` -- Handshake and encrypted message exchange.

## Serial Monitor Commands

The following commands are documented for system interaction. Confirm
that each command is implemented in the current firmware before relying
on it.

  Command                      Description
  ---------------------------- ---------------------------------------
  `SHOWKEY`                    Display the board's public key
  `SHOWMAC`                    Display the board's MAC address
  `SETPEER hex`                Configure the trusted peer public key
  `SETMAC XX:XX:XX:XX:XX:XX`   Configure the peer MAC address
  `CONNECT`                    Start the authenticated handshake
  `SEND text`                  Send an encrypted text message
  `STATUS`                     Display the current system status
  `HELP`                       Display available commands

## Security Testing

Suggested test cases include:

-   Bidirectional encrypted message exchange.
-   Message-length boundary testing.
-   Tampering detection through HMAC verification.
-   Replay rejection using sequence numbers.
-   Authentication failure with an incorrect peer public key.
-   Rejection of message transmission before session establishment.

Only mark a test as passed after running it and recording the actual
result.

## Security Considerations and Future Improvements

This project is an educational prototype and has not undergone formal
security verification.

Possible improvements include:

-   Adding handshake freshness challenges to mitigate replayed handshake
    messages.
-   Implementing packet-loss handling and handshake retransmission.
-   Protecting stored identity keys using appropriate secure storage
    features.
-   Adding automated adversarial and recovery tests.
-   Evaluating AES-GCM as an authenticated-encryption alternative.

## Technologies Used

-   ESP32
-   Arduino Framework
-   ESP-NOW
-   C/C++
-   Mbed TLS
-   Elliptic-Curve Cryptography
-   AES-256
-   SHA-256
-   HMAC-SHA256
-   HKDF-SHA256

## Project Objective

The objective is to design and implement a secure embedded communication
system that combines wireless networking with cryptographic techniques,
demonstrating how authentication, key exchange, encryption, integrity
verification, and replay protection can work together in an embedded
environment.
