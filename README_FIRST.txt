SECURE ESP32 COMMUNICATION - PATCH PACKAGE

Files in this package:
- Secure_Communication.ino
- key_manager.h
- ecdsa_module.h
- ecdh_module.h
- sha256_module.h
- aes_module.h
- hmac_module.h
- espnow_module.h
- protocol.h

IMPORTANT
1) Make a backup copy of your current Secure_Communication sketch folder first.
2) Replace only the files listed above in your existing sketch folder.
3) Keep keypad_module.h, lcd_module.h, rng_module.h and any other existing project files.
4) Do NOT erase flash/NVS and do NOT run any erase command. The identity keys and peer provisioning are stored in NVS and should remain untouched.
5) Compile first with the same ESP32 board/core setup already used by the project. Do not upload until compile succeeds.
6) Upload the same updated sketch to both boards, selecting the correct COM port for each board.
7) Open both Serial Monitors at 115200 baud, line ending Newline.
8) On one board only, type CONNECT.
9) Wait for both boards to report SECURE SESSION ESTABLISHED.
10) Send from either board: SEND Hello from A
    Then reply from the other: SEND Hello from B

KEYPAD
After the secure session is established, enter text with multi-tap: 2=ABC, 3=DEF, 4=GHI, 5=JKL, 6=MNO, 7=PQRS, 8=TUV, 9=WXYZ. Press the same key repeatedly within 750 ms to cycle letters; wait longer to commit and start the next character. 0 inserts a space; 1 cycles . , ? ! 1; * deletes the last character; # sends. A-D are reserved.

SERIAL COMMANDS
SHOWKEY
SHOWMAC
STATUS
CONNECT
SEND <text>
HELP

IMPORTANT VALIDATION NOTE
This patch has been assembled from the uploaded source files but has NOT been compiled with the user's exact Arduino CLI / ESP32 core installation or tested on the physical boards in this environment. Treat the first compile as a validation step. If it fails, send the complete first compiler error (not the entire repeated log) before uploading.

The handshake is a first integration implementation. ESP-NOW is connectionless and packet delivery is not guaranteed; if the handshake stalls, issue CONNECT again from one board. Do not describe the system as production-secure until the full protocol has been reviewed and tested, including packet loss, reset/replay, and adversarial cases.
