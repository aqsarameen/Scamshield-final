// ============================================================
//  ScamShield - Scam Message & Email Risk Scorer (simple version)
//  File   : main.cpp  (the whole program is in this one file)
//  Course : Computer Programming (1st Semester UG)
//  Team   : Member A - setup, scoring, report and main()
//           Member B - text matching and link / style checks
//           Member C - keyword database and file handling
// ============================================================
#include <iostream>
#include <fstream>
#include <cstring>
#include <cstdlib>
#include <cctype>
#include <ctime>
using namespace std;

// ============================================================
// SECTION 1: Setup: constants, structures and prototypes   (Member A)
// ============================================================
const int MAX_TEXT       = 3000;   // longest message we accept
const int MAX_WORD       = 30;     // longest keyword
const int MAX_FOUND      = 30;     // most keywords we remember per message
const int NUM_CATEGORIES = 5;
const int CAT_LINK       = 4;      // category number used for links
const int MAX_POINTS     = 70;     // this many points = 100% risk
const char* HISTORY_FILE = "history.txt";

const char* CATEGORY_NAMES[NUM_CATEGORIES] = {
    "Prize / Lottery",
    "Urgency / Threat",
    "Banking / Impersonation",
    "Money Request",
    "Click / Link"
};

struct Keyword {                       // one scam word or phrase
    char word[MAX_WORD];
    int  weight;                       // danger points
    int  category;                     // 0 to 4
};

struct ScanResult {                    // everything we learn about one message
    const Keyword* found[MAX_FOUND];   // pointers to the keywords that were found
    int foundCount;
    int categoryHit[NUM_CATEGORIES];   // 1 if this kind of trick was used
    int keywordScore;
    int linkScore;
    int styleScore;
    int comboBonus;
    int totalScore;
    int percent;                       // final risk 0 to 100
    char verdict[20];
};

// Prototypes (so the sections can be written in any order)
void        toLowerCase(char* text);
bool        isWordChar(char c);
const char* findText(const char* text, const char* pattern, bool wholeWord);
void        checkKeywords(const char* lowerText, ScanResult* r);
void        checkLinks(const char* lowerText, ScanResult* r);
void        checkStyle(const char* text, ScanResult* r);
void        analyzeMessage(const char* message, ScanResult* r);
void        calculateRisk(ScanResult* r);
void        showReport(const char* message, const ScanResult* r);
bool        readFile(const char* filename, char* buffer, int size);
void        saveToHistory(const char* message, const ScanResult* r);
void        showHistory();
bool        readLine(char* buffer, int size);
void        scanAndShow(const char* message);
void        showHowItWorks();