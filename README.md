# 🔐 Secure TCP Chat – Python

A secure client-server chat application written in Python, implementing encrypted communication using **AES**, **RSA**, and **Diffie-Hellman**, with support for multiple clients via threading and a graphical client interface.

---

## 🚀 Features

- 🔒 End-to-end encrypted messaging (AES-CBC)
- 🔑 Key exchange using:
  - RSA (public/private key encryption)
  - Diffie-Hellman key exchange
- 🌐 TCP communication with custom size-based protocol
- 👥 Multi-client server using threads
- 💬 Private messages & broadcast messages
- 🧠 Secure password storage (SHA-256 + salt)
- 🖥️ GUI client built with wxPython

---

## 🧠 Cryptography Overview

- **RSA (2048 bits)**  
  Used to securely exchange AES session keys.

- **Diffie-Hellman**  
  Used as an alternative key exchange mechanism.

- **AES (CBC mode)**  
  Used for encrypting all messages after key exchange.

---

## 📁 Project Structure

