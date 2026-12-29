#ifndef LCD_MODULE_H
#define LCD_MODULE_H

#include <Arduino.h>
#include <cstring>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>

namespace LCDModule {

  LiquidCrystal_I2C lcd(0x27, 16, 2);

  void begin() {
    Wire.begin(21, 22);
    lcd.init();
    lcd.backlight();
    lcd.clear();
    lcd.setCursor(0, 0);
    lcd.print("Secure System");
    lcd.setCursor(0, 1);
    lcd.print("Starting...");
  }

  void showInput(const char* message, int length) {
    lcd.clear();
    lcd.setCursor(0, 0);
    lcd.print("Type Message:");

    if (message == nullptr || length <= 0) {
      lcd.setCursor(0, 1);
      lcd.print("0=Space #=Send");
      return;
    }

    int start = (length > 16) ? length - 16 : 0;
    lcd.setCursor(0, 1);
    for (int i = start; i < length && i < start + 16; ++i) {
      lcd.print(message[i]);
    }
  }

  // Shows long text in 16-character pages.
  void showTextPages(const char* title, const char* text, size_t length,
                     unsigned long pageDelayMs = 1100) {
    if (text == nullptr || length == 0) {
      lcd.clear();
      lcd.setCursor(0, 0);
      lcd.print(title);
      lcd.setCursor(0, 1);
      lcd.print("(empty)");
      delay(pageDelayMs);
      return;
    }

    for (size_t offset = 0; offset < length; offset += 16) {
      lcd.clear();
      lcd.setCursor(0, 0);
      lcd.print(title);
      lcd.setCursor(0, 1);
      for (size_t i = offset; i < length && i < offset + 16; ++i) {
        char c = text[i];
        lcd.print((c >= 32 && c <= 126) ? c : '.');
      }
      delay(pageDelayMs);
    }
  }

  // Shows binary data as HEX, eight bytes per LCD page.
  void showHexPages(const char* title, const uint8_t* data, size_t length,
                    unsigned long pageDelayMs = 1100) {
    if (data == nullptr || length == 0) return;

    char line[17];
    const char* hex = "0123456789ABCDEF";

    for (size_t offset = 0; offset < length; offset += 8) {
      size_t count = (length - offset > 8) ? 8 : length - offset;
      for (size_t i = 0; i < count; ++i) {
        line[i * 2] = hex[data[offset + i] >> 4];
        line[i * 2 + 1] = hex[data[offset + i] & 0x0F];
      }
      line[count * 2] = '\0';

      lcd.clear();
      lcd.setCursor(0, 0);
      lcd.print(title);
      lcd.setCursor(0, 1);
      lcd.print(line);
      delay(pageDelayMs);
    }
  }

  void showStatus(const char* status) {
    lcd.clear();
    lcd.setCursor(0, 0);
    lcd.print(status);
  }

  void showReceivedMessage(const char* message) {
    if (message == nullptr) return;
    showTextPages("Decrypted:", message, strlen(message), 1100);
  }
}

#endif
