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

## C++ Concepts Used

| Concept | Where |
|---------|-------|
| Structures | `Keyword` and `ScanResult` |
| Arrays | keyword database, link markers, category names, `categoryHit`, the found-keywords list |
| Pointers | text matching (`findText`, `toLowerCase`), looping over the keyword database, and `ScanResult.found`, which stores pointers to the matched keywords |
| Loops | scanning text, checking every keyword, the menu loop, drawing the risk bar |
| Functions | every task is its own function (16 functions including `main`) |
| File handling (bonus) | reading an email from a text file, saving to and reading `history.txt` |

## How to Compile and Run

Open a terminal in the project folder and run:

```
g++ -std=c++11 -o scamshield main.cpp
```

Run on Windows:

```
scamshield.exe
```

Run on Linux / macOS:

```
./scamshield
```

Quick demo: choose option 2 and press Enter to scan the built-in sample email.

## How the Risk Score Works

Risk % = total points / 70 (maximum 100%).
Total points = keyword points + link points + writing style points + combo bonus.

| Risk | Verdict |
|------|---------|
| 0 - 30% | SAFE |
| 31 - 60% | SUSPICIOUS |
| 61 - 100% | LIKELY SCAM |

## Limitations

Keyword scoring is not perfect. A real message that uses words like "verify" may be flagged, and a new type of scam that uses unknown words may be missed. The program is a helper, not a replacement for careful judgment.