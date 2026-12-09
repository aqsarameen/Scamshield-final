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

// ============================================================
// SECTION 2: Keyword database  
// ============================================================
// Each entry is: {"word or phrase", danger points, category}
// Categories: 0 Prize  1 Urgency  2 Banking/Impersonation  3 Money  4 Click/Link
// Roman Urdu words are included for local scams.
const Keyword KEYWORDS[] = {
    // 0: Prize / Lottery
    {"congratulations", 4, 0}, {"you have won", 10, 0}, {"you won", 9, 0},
    {"winner", 7, 0}, {"lottery", 8, 0}, {"jackpot", 8, 0}, {"prize", 6, 0},
    {"lucky draw", 8, 0}, {"free gift", 7, 0}, {"reward", 4, 0},
    {"claim your", 5, 0}, {"inaam", 9, 0}, {"jeet gaye", 8, 0}, {"mubarak ho", 6, 0},

    // 1: Urgency / Threat
    {"urgent", 5, 1}, {"urgently", 5, 1}, {"immediately", 4, 1}, {"act now", 6, 1},
    {"expires today", 6, 1}, {"within 24 hours", 7, 1}, {"final warning", 7, 1},
    {"last chance", 5, 1}, {"suspended", 6, 1}, {"blocked", 5, 1}, {"locked", 5, 1},
    {"legal action", 7, 1}, {"arrested", 6, 1}, {"foran", 5, 1}, {"jaldi", 4, 1},
    {"account band", 7, 1},

    // 2: Banking / Impersonation
    {"verify", 8, 2}, {"password", 5, 2}, {"otp", 8, 2}, {"your pin", 7, 2},
    {"cvv", 9, 2}, {"card number", 8, 2}, {"bank account", 4, 2}, {"your account", 3, 2},
    {"login", 4, 2}, {"cnic", 6, 2}, {"kyc", 7, 2}, {"security alert", 5, 2},
    {"unusual activity", 6, 2}, {"apna otp", 9, 2}, {"dear customer", 6, 2},
    {"bisp", 7, 2},

    // 3: Money Request
    {"send money", 8, 3}, {"processing fee", 8, 3}, {"registration fee", 8, 3},
    {"western union", 8, 3}, {"bitcoin", 7, 3}, {"double your money", 10, 3},
    {"guaranteed returns", 9, 3}, {"easy money", 8, 3}, {"work from home", 5, 3},
    {"gift card", 7, 3}, {"loan approved", 7, 3}, {"pay now", 5, 3},
    {"paisay bhejain", 8, 3}, {"ghar baithe", 6, 3},

    // 4: Click / Link
    {"click here", 6, 4}, {"click the link", 6, 4}, {"download now", 5, 4},
    {"open attachment", 6, 4}, {"follow the link", 5, 4}, {"apk", 7, 4},
    {"click karein", 6, 4}
};
const int KEYWORD_COUNT = sizeof(KEYWORDS) / sizeof(KEYWORDS[0]);

// Parts of a web address that make a link risky (searched anywhere in the text)
const Keyword LINK_MARKERS[] = {
    {"http://", 10, 4}, {"https://", 5, 4}, {"www.", 5, 4},
    {"bit.ly", 15, 4}, {"tinyurl", 15, 4},
    {".xyz", 10, 4}, {".top", 10, 4}, {".click", 10, 4}, {".tk", 10, 4}
};
const int LINK_MARKER_COUNT = sizeof(LINK_MARKERS) / sizeof(LINK_MARKERS[0]);

// ============================================================
// SECTION 3: Text matching with pointers   (Member B)
// ============================================================
// Change a whole string to lowercase by walking a pointer over it
void toLowerCase(char* text) {
    for (char* p = text; *p != '\0'; p++) {
        *p = (char)tolower((unsigned char)*p);
    }
}

// Is this character a letter or a digit?
bool isWordChar(char c) {
    return isalnum((unsigned char)c) != 0;
}

// Look for 'pattern' inside 'text'. Returns a pointer to it, or nullptr.
// If wholeWord is true, "win" is NOT found inside "window".
const char* findText(const char* text, const char* pattern, bool wholeWord) {
    int len = (int)strlen(pattern);
    for (const char* p = text; *p != '\0'; p++) {
        if (strncmp(p, pattern, len) != 0) continue;
        if (wholeWord) {
            if (p != text && isWordChar(*(p - 1))) continue;   // letter before it
            if (isWordChar(*(p + len))) continue;              // letter after it
        }
        return p;
    }
    return nullptr;
}

// Check every keyword of the database against the message
void checkKeywords(const char* lowerText, ScanResult* r) {
    const Keyword* k = KEYWORDS;                  // pointer to the current keyword
    for (int i = 0; i < KEYWORD_COUNT; i++, k++) {
        if (r->foundCount >= MAX_FOUND) break;
        if (findText(lowerText, k->word, true) != nullptr) {
            r->found[r->foundCount] = k;          // remember a pointer to it
            r->foundCount++;
            r->keywordScore += k->weight;
            r->categoryHit[k->category] = 1;
        }
    }
}

// ============================================================
// SECTION 4: Link check and writing style check  
// ============================================================
// Give points for risky parts of web addresses (maximum 40 points)
void checkLinks(const char* lowerText, ScanResult* r) {
    const Keyword* m = LINK_MARKERS;
    for (int i = 0; i < LINK_MARKER_COUNT; i++, m++) {
        if (findText(lowerText, m->word, false) != nullptr) {
            r->linkScore += m->weight;
        }
    }
    if (r->linkScore > 40) r->linkScore = 40;
    if (r->linkScore > 0) r->categoryHit[CAT_LINK] = 1;
}

// Scammers WRITE IN CAPITALS and use many !!! marks
void checkStyle(const char* text, ScanResult* r) {
    int letters = 0, capitals = 0, exclamations = 0;

    for (const char* p = text; *p != '\0'; p++) {
        if (isalpha((unsigned char)*p)) {
            letters++;
            if (isupper((unsigned char)*p)) capitals++;
        } else if (*p == '!') {
            exclamations++;
        }
    }

    if (letters >= 20 && capitals * 100 / letters > 50) r->styleScore += 10;
    if (exclamations >= 3) r->styleScore += 5;
}
// ============================================================
// SECTION 5: Risk score and report  
// ============================================================
// Run all the checks on one message
void analyzeMessage(const char* message, ScanResult* r) {
    memset(r, 0, sizeof(ScanResult));             // start with all zeros

    char lower[MAX_TEXT];                         // a lowercase copy for matching
    strncpy(lower, message, MAX_TEXT - 1);
    lower[MAX_TEXT - 1] = '\0';
    toLowerCase(lower);

    checkKeywords(lower, r);
    checkLinks(lower, r);
    checkStyle(message, r);
    calculateRisk(r);
}

// Add up the points, give a combo bonus, and decide the verdict
void calculateRisk(ScanResult* r) {
    // Combo bonus: scams usually mix several tricks together
    int tricks = 0;
    for (int i = 0; i < NUM_CATEGORIES; i++) {
        tricks += r->categoryHit[i];
    }
    if (tricks >= 4)      r->comboBonus = 25;
    else if (tricks == 3) r->comboBonus = 15;
    else if (tricks == 2) r->comboBonus = 8;

    r->totalScore = r->keywordScore + r->linkScore + r->styleScore + r->comboBonus;

    r->percent = r->totalScore * 100 / MAX_POINTS;
    if (r->percent > 100) r->percent = 100;

    if (r->percent <= 30)      strcpy(r->verdict, "SAFE");
    else if (r->percent <= 60) strcpy(r->verdict, "SUSPICIOUS");
    else                       strcpy(r->verdict, "LIKELY SCAM");
}

// Print the result on the screen
void showReport(const char* message, const ScanResult* r) {
    cout << "\n=============== SCAN REPORT ===============\n";
    cout << "Message: " << message << "\n\n";

    cout << "Risk   : [";
    for (int i = 0; i < 20; i++) {
        cout << (i < r->percent / 5 ? '#' : '-');       // 20 boxes = 100%
    }
    cout << "] " << r->percent << "%\n";
    cout << "Verdict: " << r->verdict << "\n";

    cout << "\nScam words found: " << r->foundCount << "\n";
    for (int i = 0; i < r->foundCount; i++) {
        const Keyword* k = r->found[i];
        cout << "  - " << k->word << "  (" << CATEGORY_NAMES[k->category]
             << ", +" << k->weight << ")\n";
    }

    cout << "\nPoints: keywords " << r->keywordScore
         << ", links " << r->linkScore
         << ", writing style " << r->styleScore
         << ", combo bonus " << r->comboBonus
         << " = " << r->totalScore << "\n";

    cout << "\nAdvice:\n";
    if (r->percent > 60) {
        cout << "  * Do NOT click any link or open any attachment.\n";
        cout << "  * Never share your OTP, PIN, password or CNIC.\n";
        cout << "  * Do not send money. Block the sender.\n";
    } else if (r->percent > 30) {
        cout << "  * Be careful. Check the sender before you click anything.\n";
        cout << "  * Contact the company using its official number.\n";
    } else {
        cout << "  * Looks safe, but never share your OTP or PIN with anyone.\n";
    }
    cout << "===========================================\n";
}

// ============================================================
// SECTION 6: File handling  
// ============================================================
// Read a whole text file (for example a saved email) into one string
bool readFile(const char* filename, char* buffer, int size) {
    ifstream file(filename);
    if (!file.is_open()) return false;

    char c;
    int i = 0;
    while (file.get(c) && i < size - 1) {
        if (c == '\n' || c == '\r' || c == '\t') c = ' ';    // make it one line
        buffer[i++] = c;
    }
    buffer[i] = '\0';
    file.close();
    return true;
}

// Add one line to the history file:  time | risk | verdict | message
void saveToHistory(const char* message, const ScanResult* r) {
    ofstream file(HISTORY_FILE, ios::app);                   // app = add at the end
    if (!file.is_open()) {
        cout << "Could not save history.\n";
        return;
    }

    time_t now = time(nullptr);
    char stamp[20];
    strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M", localtime(&now));

    char shortMsg[61];                                       // keep the first 60 characters
    strncpy(shortMsg, message, 60);
    shortMsg[60] = '\0';

    file << stamp << " | " << r->percent << "% | " << r->verdict
         << " | " << shortMsg << "\n";
    file.close();
}

// Show every line of the history file
void showHistory() {
    ifstream file(HISTORY_FILE);
    if (!file.is_open()) {
        cout << "\nNo history yet. Scan a message first.\n";
        return;
    }

    cout << "\n============== SCAN HISTORY ==============\n";
    char line[300];
    int n = 0;
    while (file.getline(line, 300)) {
        n++;
        cout << n << ". " << line << "\n";
    }
    if (n == 0) cout << "History is empty.\n";
    cout << "==========================================\n";
    file.close();
}
// ============================================================
// SECTION 7: Menu and main()   (Member A)
// ============================================================
// A built-in sample email so you can demo option 2 without any file
const char* SAMPLE_EMAIL =
    "Subject: URGENT - Your PayPal account is locked  Dear Customer, we detected "
    "suspicious activity. Your account has been suspended. Verify your identity "
    "within 24 hours or legal action will be taken. Click here to log in and "
    "confirm your password: http://192.168.10.5/paypal/login";

// Read one line from the keyboard safely. Returns false if the input ended.
bool readLine(char* buffer, int size) {
    cin.getline(buffer, size);
    if (cin.eof()) return false;
    if (cin.fail()) {                 // the line was too long
        cin.clear();
        cin.ignore(100000, '\n');
    }
    return true;
}

// Analyse a message, show the report and save it to history
void scanAndShow(const char* message) {
    ScanResult result;
    analyzeMessage(message, &result);
    showReport(message, &result);
    saveToHistory(message, &result);
    cout << "(Saved to " << HISTORY_FILE << ")\n";
}

void showHowItWorks() {
    cout << "\n---------- HOW SCORING WORKS ----------\n";
    cout << "1. The message is searched for scam words. Each word has danger points.\n";
    cout << "2. Risky links (bit.ly, http, .xyz ...) add points.\n";
    cout << "3. WRITING IN CAPITALS and many !!! add points.\n";
    cout << "4. Combo bonus: using several tricks together (prize + urgency + link)\n";
    cout << "   adds extra points.\n";
    cout << "5. Risk % = total points / " << MAX_POINTS << " (maximum 100%)\n";
    cout << "   0-30% SAFE    31-60% SUSPICIOUS    61-100% LIKELY SCAM\n";
    cout << "Note: this is keyword based. It can flag a real message and miss a\n";
    cout << "new kind of scam, so always double check.\n";
    cout << "---------------------------------------\n";
}
int main() {
    char message[MAX_TEXT];
    char input[100];
    bool running = true;

    cout << "ScamShield ready. " << KEYWORD_COUNT << " scam keywords loaded.\n";

    while (running) {
        cout << "\n====== SCAMSHIELD ======\n";
        cout << " 1. Scan a message\n";
        cout << " 2. Scan an email (from a text file)\n";
        cout << " 3. View scan history\n";
        cout << " 4. How the scoring works\n";
        cout << " 5. Exit\n";
        cout << "Enter your choice (1-5): ";
        if (!readLine(input, 100)) break;

        int choice = atoi(input);

        if (choice == 1) {
            cout << "Paste the message on ONE line and press Enter:\n> ";
            if (!readLine(message, MAX_TEXT)) break;
            if (message[0] == '\0') cout << "No text entered.\n";
            else scanAndShow(message);
        }
        else if (choice == 2) {
            cout << "Email file name (press Enter to use the built-in sample email): ";
            if (!readLine(input, 100)) break;
            if (input[0] == '\0') {
                scanAndShow(SAMPLE_EMAIL);
            } else if (readFile(input, message, MAX_TEXT) && message[0] != '\0') {
                scanAndShow(message);
            } else {
                cout << "Could not read that file (or it is empty).\n";
            }
        }
        else if (choice == 3) {
            showHistory();
        }
        else if (choice == 4) {
            showHowItWorks();
        }
        else if (choice == 5) {
            running = false;
        }
        else {
            cout << "Invalid choice. Please enter a number from 1 to 5.\n";
        }
    }

    cout << "\nStay safe online. Goodbye!\n";
    return 0;
}