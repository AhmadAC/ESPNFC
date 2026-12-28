# Card Keys (ESP-IDF 5.3, ESP32)

One zip, two uses: import it into WebLauncher as the app, and put its files in a GitHub repo to build the firmware.

## Wiring
PN532 in I2C mode: SDA 21, SCL 22, VCC, GND. Relay input: GPIO 26. IRQ and RST are not needed.

## Build
1. Put these files in a private repo, keeping the folders (.github included).
2. Optional but advised: Settings > Secrets and variables > Actions, add WIFI_PASS (8+ characters) and ADMIN_PIN.
   Without them the defaults are change-me-wifi and change-me-admin.
3. Actions > Build Card Keys > download the cardkeys-firmware artifact.
4. Flash cardkeys-full.bin at address 0x0 from a computer (for example with Espressif's esptool-js web flasher).

## Use
Join the CardKeys Wi-Fi, open the app (or http://192.168.4.1), enter the admin password.

MIFARE Classic cards can be cloned. Do not rely on this for a real front door.
