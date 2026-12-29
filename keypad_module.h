
#ifndef KEYPAD_MODULE_H
#define KEYPAD_MODULE_H

#include <Arduino.h>
#include <Keypad.h>

namespace KeypadModule {

  const byte ROWS = 4;
  const byte COLS = 4;

  const char keys[ROWS][COLS] = {
    {'1', '2', '3', 'A'},
    {'4', '5', '6', 'B'},
    {'7', '8', '9', 'C'},
    {'*', '0', '#', 'D'}
  };

  byte rowPins[ROWS] = {32, 33, 25, 26};
  byte colPins[COLS] = {27, 18, 19, 23};

  Keypad keypad = Keypad(
    makeKeymap(keys),
    rowPins,
    colPins,
    ROWS,
    COLS
  );

  void begin() {
    // Keypad initialization is handled by the library.
  }

  char getKey() {
    return keypad.getKey();
  }

}

#endif
