# ScamShield: Scam Message & Email Risk Scorer

A C++ console program that checks a text message or email for scam signs and gives a **risk percentage** and a verdict: **SAFE**, **SUSPICIOUS** or **LIKELY SCAM**.

**Course:** Computer Programming (1st Semester UG), Semester Project

## Team Members

| Name | Registration No. | GitHub Username | Role |
|------|------------------|-----------------|------|
| (AQSA RAMEEN, Team Leader) | (09-131262-018) | (aqsa rameen) | Setup, risk score, report and `main()` (Sections 1, 5, 7 of `main.cpp`) |
| (MEERAB FATIMA) | (09-131262-044) | (Meerab65) | Text matching with pointers, link and style checks (Sections 3, 4) |
| (SAMRA KHAN) | (09-131262-082) | (samrakhangiki-png!) | Keyword database, file handling and documentation (Sections 2, 6, README) |

## Project Files

| File | Purpose |
|------|---------|
| `main.cpp` | The whole program (7 numbered sections) |
| `README.md` | This file |
| `.gitignore` | Stops Git from uploading the compiled program and personal scan history |

The program also creates `history.txt` by itself when you scan a message.

## Features

- Detects 67 scam keywords and phrases in 5 categories (prize, urgency, banking, money, click/link), including Roman Urdu scam phrases
- Checks links (shortened links, `http`, odd endings like `.xyz`)
- Checks writing style (WRITING IN CAPITALS, many `!`)
- Combo bonus when several scam tricks are used together
- Shows a risk percentage, a risk bar, the verdict, the scam words found and safety advice
- Scans a typed message, or an email saved in a text file (or a built-in sample email)
- Saves every scan to a history file and shows it agains