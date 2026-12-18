// =====================================================================
// Password Vault & Strength Analyzer — Data Structures project
// Team: Maira Asim, Hafsa Noor, Marwa Nadeem
//
// C++ core of the browser extension, compiled to WebAssembly with em++.
// Data structures:
//   HashTable  domain -> account            (add / find / update / delete)
//   Trie       domain names                 (search as you type)
//   MinHeap    accounts by weakness and age (health check)
// The popup calls the extern "C" functions at the bottom of this file.
// Encryption is done by the browser (Web Crypto AES-256-GCM), not here.
// =====================================================================
#include <algorithm>
#include <cctype>
#include <climits>
#include <cmath>
#include <cstdlib>
#include <ctime>
#include <sstream>
#include <string>
#include <vector>
#include <sys/random.h>

using namespace std;

string lower(string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }

string toHex(const string& s) {
    const char* d = "0123456789abcdef"; string r;
    for (unsigned char c : s) { r += d[c >> 4]; r += d[c & 15]; }
    return r;
}
int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
bool fromHex(const string& h, string& out) {
    out.clear();
    if (h.size() % 2) return false;
    for (size_t i = 0; i < h.size(); i += 2) {
        int a = hexVal(h[i]), b = hexVal(h[i + 1]);
        if (a < 0 || b < 0) return false;
        out += (char)(a * 16 + b);
    }
    return true;
}

// Secure randomness: in the browser, getentropy() uses crypto.getRandomValues().
static unsigned int secureRandom32() {
    unsigned int v;
    if (getentropy(&v, sizeof v) != 0) abort();   // never fall back to weak randomness
    return v;
}
// Uniform number in [0, n) with no modulo bias (rejection sampling).
int randomBelow(int n) {
    unsigned int limit = UINT_MAX - (UINT_MAX % (unsigned int)n);
    unsigned int v;
    do { v = secureRandom32(); } while (v >= limit);
    return (int)(v % (unsigned int)n);
}
void wipe(string& s) { for (char& c : s) c = 0; s.clear(); }

struct Entry { string user, pass; long long created, updated; };

template <class V>
class HashTable {
    struct Node { string key; V val; Node* next; };
    vector<Node*> b;
    size_t count = 0;

    size_t indexOf(const string& k, size_t cap) const {
        unsigned long long h = 1469598103934665603ULL;
        for (unsigned char c : k) { h ^= c; h *= 1099511628211ULL; }
        return (size_t)(h % cap);
    }
    void grow() {
        vector<Node*> nb(b.size() * 2, nullptr);
        for (Node* x : b)
            while (x) { Node* nx = x->next; size_t i = indexOf(x->key, nb.size()); x->next = nb[i]; nb[i] = x; x = nx; }
        b.swap(nb);
    }
public:
    HashTable() : b(16, nullptr) {}
    ~HashTable() { clear(); }
    HashTable(const HashTable&) = delete;
    HashTable& operator=(const HashTable&) = delete;

    bool insert(const string& key, const V& val) {
        if (find(key)) return false;
        if ((count + 1) * 4 > b.size() * 3) grow();
        size_t i = indexOf(key, b.size());
        b[i] = new Node{ key, val, b[i] };
        count++;
        return true;
    }
    V* find(const string& key) const {
        for (Node* x = b[indexOf(key, b.size())]; x; x = x->next)
            if (x->key == key) return &x->val;
        return nullptr;
    }
    bool erase(const string& key) {
        size_t i = indexOf(key, b.size());
        Node* prev = nullptr;
        for (Node* x = b[i]; x; prev = x, x = x->next)
            if (x->key == key) {
                if (prev) prev->next = x->next; else b[i] = x->next;
                delete x; count--;
                return true;
            }
        return false;
    }
    template <class F> void forEach(F f) const {
        for (Node* x : b) for (; x; x = x->next) f(x->key, x->val);
    }
    void clear() {
        for (Node*& x : b) { while (x) { Node* nx = x->next; delete x; x = nx; } x = nullptr; }
        count = 0;
    }
    size_t size() const { return count; }
};

class Trie {
    struct Node { Node* kid[128] = {}; bool end = false; };
    Node* root = new Node();

    static bool noKids(const Node* n) { for (auto k : n->kid) if (k) return false; return true; }
    static void destroy(Node* n) { if (!n) return; for (auto k : n->kid) destroy(k); delete n; }

    bool removeRec(Node* n, const string& w, size_t d, bool& removed) {
        if (d == w.size()) {
            if (!n->end) return false;
            n->end = false; removed = true;
            return noKids(n);
        }
        Node*& child = n->kid[(unsigned char)w[d]];
        if (!child) return false;
        if (removeRec(child, w, d + 1, removed)) {
            delete child; child = nullptr;
            return !n->end && noKids(n);
        }
        return false;
    }
    void collect(const Node* n, string& cur, vector<string>& out, size_t limit) const {
        if (out.size() >= limit) return;
        if (n->end) out.push_back(cur);
        for (int c = 0; c < 128; c++)
            if (n->kid[c]) { cur += (char)c; collect(n->kid[c], cur, out, limit); cur.pop_back(); }
    }
public:
    Trie() {}
    ~Trie() { destroy(root); }
    Trie(const Trie&) = delete;
    Trie& operator=(const Trie&) = delete;

    void insert(const string& w) {
        Node* n = root;
        for (unsigned char c : w) {
            if (c >= 128) return;
            if (!n->kid[c]) n->kid[c] = new Node();
            n = n->kid[c];
        }
        n->end = true;
    }
    bool remove(const string& w) { bool removed = false; removeRec(root, w, 0, removed); return removed; }
    void clear() { destroy(root); root = new Node(); }
    vector<string> startsWith(const string& prefix, size_t limit = 10) const {
        vector<string> out;
        const Node* n = root;
        for (unsigned char c : prefix) {
            if (c >= 128 || !n->kid[c]) return out;
            n = n->kid[c];
        }
        string cur = prefix;
        collect(n, cur, out, limit);
        return out;
    }
};

template <class T>
class MinHeap {
    vector<T> a;
    void up(size_t i) {
        while (i > 0 && a[i] < a[(i - 1) / 2]) { swap(a[i], a[(i - 1) / 2]); i = (i - 1) / 2; }
    }
    void down(size_t i) {
        for (;;) {
            size_t l = 2 * i + 1, r = l + 1, m = i;
            if (l < a.size() && a[l] < a[m]) m = l;
            if (r < a.size() && a[r] < a[m]) m = r;
            if (m == i) return;
            swap(a[i], a[m]); i = m;
        }
    }
public:
    bool empty() const { return a.empty(); }
    size_t size() const { return a.size(); }
    void push(const T& x) { a.push_back(x); up(a.size() - 1); }
    const T& top() const { return a[0]; }
    T pop() {
        T t = a[0];
        a[0] = a.back(); a.pop_back();
        if (!a.empty()) down(0);
        return t;
    }
    void build(const vector<T>& items) {
        a = items;
        for (size_t i = a.size() / 2; i-- > 0;) down(i);
    }
};

struct Strength { int score; double bits; string label; vector<string> issues; };

Strength analyze(const string& pw) {
    static const char* common[] = { "password", "123456", "qwerty", "abc123", "letmein", "admin",
                                    "welcome", "iloveyou", "monkey", "dragon", "login", "master" };
    Strength s; s.score = 0; s.bits = 0;
    if (pw.empty()) { s.label = "Very Weak"; s.issues.push_back("Empty password"); return s; }

    bool lo = false, up = false, di = false, sy = false;
    for (unsigned char c : pw) {
        if (islower(c)) lo = true; else if (isupper(c)) up = true;
        else if (isdigit(c)) di = true; else sy = true;
    }
    int pool = (lo ? 26 : 0) + (up ? 26 : 0) + (di ? 10 : 0) + (sy ? 33 : 0);
    s.bits = pw.size() * log2((double)pool);

    if (pw.size() < 12) s.issues.push_back("Use at least 12 characters");
    if (!lo || !up) s.issues.push_back("Mix upper and lower case");
    if (!di) s.issues.push_back("Add a digit");
    if (!sy) s.issues.push_back("Add a symbol");

    string l = lower(pw);
    for (size_t i = 0; i + 2 < l.size(); i++) {
        int d1 = l[i + 1] - l[i], d2 = l[i + 2] - l[i + 1];
        if (d1 == d2 && (d1 == 1 || d1 == -1)) { s.bits -= 12; s.issues.push_back("Contains a sequence like abc/123"); break; }
    }
    for (size_t i = 0; i + 2 < pw.size(); i++)
        if (pw[i] == pw[i + 1] && pw[i] == pw[i + 2]) { s.bits -= 10; s.issues.push_back("Repeated characters"); break; }
    for (const char* c : common)
        if (l.find(c) != string::npos) { s.bits = min(s.bits, 12.0); s.issues.push_back("Contains a common password"); break; }

    if (s.bits < 0) s.bits = 0;
    s.score = (int)min(100.0, s.bits / 80.0 * 100.0);
    s.label = s.score < 25 ? "Very Weak" : s.score < 45 ? "Weak" : s.score < 65 ? "Fair" : s.score < 85 ? "Good" : "Strong";
    return s;
}

struct AuditItem {
    string domain; int score; int ageDays; double priority;
    bool operator<(const AuditItem& o) const {
        if (priority != o.priority) return priority < o.priority;
        return domain < o.domain;
    }
};

// Escapes text so it is safe inside a JSON string.
// Control characters (tab, newline, ...) are written as \u00XX instead of being
// turned into spaces, so a password comes back exactly as it was saved.
string jsonEscape(const string& s) {
    static const char* hex = "0123456789abcdef";
    string r;
    for (unsigned char c : s) {
        if (c == '"') r += "\\\"";
        else if (c == '\\') r += "\\\\";
        else if (c < 0x20) { r += "\\u00"; r += hex[c >> 4]; r += hex[c & 15]; }
        else r += (char)c;
    }
    return r;
}

// One row of the account list (passwords are never part of the list).
struct ListItem { string domain, user; int ageDays; };

// Password generator. randomBelow() has no modulo bias.
// It guarantees at least one character from every selected group, then shuffles (Fisher-Yates).
string generatePassword(int len, bool up, bool lo, bool di, bool sy) {
    vector<string> sets;
    if (up) sets.push_back("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    if (lo) sets.push_back("abcdefghijklmnopqrstuvwxyz");
    if (di) sets.push_back("0123456789");
    if (sy) sets.push_back("!@#$%^&*()-_=+[]{}");
    if (sets.empty()) { sets.push_back("abcdefghijklmnopqrstuvwxyz"); sets.push_back("0123456789"); }
    if (len < 8) len = 8;
    if (len > 64) len = 64;

    string all, pw;
    for (auto& s : sets) all += s;
    for (auto& s : sets) pw += s[randomBelow((int)s.size())];
    while ((int)pw.size() < len) pw += all[randomBelow((int)all.size())];
    for (int i = (int)pw.size() - 1; i > 0; i--) swap(pw[i], pw[randomBelow(i + 1)]);
    return pw;
}

// Cleans what the user typed into a bare domain: "https://www.GitHub.com/login" -> "github.com".
// Returns "" if it is not a valid domain.
string normalizeDomain(string d) {
    d = lower(d);
    size_t p;
    if ((p = d.find("://")) != string::npos) d.erase(0, p + 3);
    if (d.rfind("www.", 0) == 0) d.erase(0, 4);
    if ((p = d.find_first_of("/?#")) != string::npos) d.erase(p);
    while (!d.empty() && d.back() == ' ') d.pop_back();
    while (!d.empty() && d.front() == ' ') d.erase(0, 1);
    if (d.empty() || d.size() > 100) return "";
    for (unsigned char c : d) if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return "";
    return d;
}

// =====================================================================
// The vault. To save, the whole vault is handed to JavaScript as text,
// which encrypts ALL of it (domains included) and stores it on this device.
// =====================================================================
#ifdef __EMSCRIPTEN__
#include <emscripten/emscripten.h>
#define EXPORT extern "C" EMSCRIPTEN_KEEPALIVE
#else
#define EXPORT extern "C"
#endif

class Vault {
    static const int MAX_AGE_DAYS = 90;
    HashTable<Entry> table;   // domain -> Entry {user, pass, created, updated}   O(1) lookup
    Trie trie;                // domain names                                     prefix search

    static void wipeEntry(Entry& e) { wipe(e.user); wipe(e.pass); }
public:
    ~Vault() { clear(); }

    void clear() {
        table.forEach([](const string&, Entry& e) { wipeEntry(e); });
        table.clear();
        trie.clear();
    }
    size_t count() const { return table.size(); }

    // Each returns "" on success, otherwise an error message.
    string add(const string& rawDomain, const string& user, const string& pass) {
        string d = normalizeDomain(rawDomain);
        if (d.empty()) return "invalid domain";
        if (pass.empty()) return "Password is empty";
        long long now = (long long)time(nullptr);
        if (!table.insert(d, Entry{ user, pass, now, now })) return "Domain already exists";
        trie.insert(d);
        return "";
    }
    string update(const string& rawDomain, const string& user, const string& pass) {
        string d = normalizeDomain(rawDomain);
        Entry* e = d.empty() ? nullptr : table.find(d);
        if (!e) return "Domain not found";
        if (pass.empty()) return "Password is empty";
        wipeEntry(*e);
        e->user = user; e->pass = pass;
        e->updated = (long long)time(nullptr);
        return "";
    }
    string remove(const string& rawDomain) {
        string d = normalizeDomain(rawDomain);
        Entry* e = d.empty() ? nullptr : table.find(d);
        if (!e) return "Domain not found";
        wipeEntry(*e);
        table.erase(d);
        trie.remove(d);
        return "";
    }
    const Entry* find(const string& rawDomain) const {
        string d = normalizeDomain(rawDomain);
        return d.empty() ? nullptr : table.find(d);
    }

    // All entries WITHOUT passwords (a password is only read when the user clicks show/copy).
    vector<ListItem> list() const {
        vector<ListItem> items;
        long long now = (long long)time(nullptr);
        table.forEach([&](const string& d, Entry& e) {
            items.push_back({ d, e.user, (int)((now - e.updated) / 86400) });
        });
        sort(items.begin(), items.end(), [](const ListItem& a, const ListItem& b) { return a.domain < b.domain; });
        return items;
    }

    // Trie prefix search (no 10-result cap any more).
    vector<string> search(const string& prefix) const { return trie.startsWith(lower(prefix), 100000); }

    // Min-heap audit: weakest + oldest first.
    vector<AuditItem> audit(size_t topK) const {
        vector<AuditItem> items;
        long long now = (long long)time(nullptr);
        table.forEach([&](const string& d, Entry& e) {
            int score = analyze(e.pass).score;
            int age = (int)((now - e.updated) / 86400);
            double prio = score - age / 3.0 - (age > MAX_AGE_DAYS ? 40 : 0);
            items.push_back({ d, score, age, prio });
        });
        MinHeap<AuditItem> heap;
        heap.build(items);
        vector<AuditItem> out;
        while (!heap.empty() && out.size() < topK) out.push_back(heap.pop());
        return out;
    }

    // Saved text (JavaScript encrypts it straight away). Every field is hex, so no
    // character in a username or password can break the format.
    //   PVW1
    //   <hex domain> <hex user> <hex pass> <created> <updated>
    string serialize() const {
        string out = "PVW1\n";
        table.forEach([&](const string& d, Entry& e) {
            out += toHex(d) + " " + toHex(e.user) + " " + toHex(e.pass) + " " +
                   to_string(e.created) + " " + to_string(e.updated) + "\n";
        });
        return out;
    }

    // Rebuilds the HashTable and Trie. Returns the number of entries, or -1 if the text is damaged.
    int load(const string& text) {
        clear();
        if (text.empty()) return 0;
        istringstream in(text);
        string line;
        if (!getline(in, line) || line != "PVW1") return -1;
        int n = 0;
        while (getline(in, line)) {
            if (line.empty()) continue;
            istringstream row(line);
            string dh, uh, ph, extra;
            long long created, updated;
            Entry e{ "", "", 0, 0 };
            string d;
            bool ok = (row >> dh >> uh >> ph >> created >> updated) && !(row >> extra)   // exactly 5 fields
                      && fromHex(dh, d) && fromHex(uh, e.user) && fromHex(ph, e.pass)
                      && !d.empty() && normalizeDomain(d) == d;
            if (ok) { e.created = created; e.updated = updated; ok = table.insert(d, e); }
            wipeEntry(e); wipe(ph); wipe(line);
            if (!ok) { clear(); return -1; }
            trie.insert(d);
            n++;
        }
        return n;
    }
};

static Vault g_vault;
static string g_out;   // the last text returned to JavaScript (wiped on every call)

static const char* give(string s) { wipe(g_out); g_out = std::move(s); return g_out.c_str(); }
static string str(const char* p) { return p ? string(p) : string(); }
static string statusJson(const string& err) {
    return err.empty() ? string("{\"status\":\"success\"}")
                       : "{\"status\":\"error\",\"message\":\"" + jsonEscape(err) + "\"}";
}
static string itemJson(const ListItem& it) {
    return "{\"domain\":\"" + jsonEscape(it.domain) + "\",\"user\":\"" + jsonEscape(it.user) +
           "\",\"ageDays\":" + to_string(it.ageDays) + "}";
}

// ---- functions the popup calls ----

EXPORT const char* vault_strength(const char* pw) {
    Strength s = analyze(str(pw));
    bool common = false;
    string issues;
    for (size_t i = 0; i < s.issues.size(); i++) {
        if (s.issues[i] == "Contains a common password") common = true;
        issues += "\"" + jsonEscape(s.issues[i]) + "\"";
        if (i + 1 < s.issues.size()) issues += ",";
    }
    return give("{\"score\":" + to_string(s.score) + ",\"bits\":" + to_string((int)s.bits) +
                ",\"label\":\"" + s.label + "\",\"common\":" + (common ? "true" : "false") +
                ",\"issues\":[" + issues + "]}");
}

EXPORT const char* vault_generate(int len, int upper, int lowerCase, int digits, int symbols) {
    return give(generatePassword(len, upper != 0, lowerCase != 0, digits != 0, symbols != 0));
}

EXPORT const char* vault_add(const char* d, const char* u, const char* p)    { return give(statusJson(g_vault.add(str(d), str(u), str(p)))); }
EXPORT const char* vault_update(const char* d, const char* u, const char* p) { return give(statusJson(g_vault.update(str(d), str(u), str(p)))); }
EXPORT const char* vault_delete(const char* d)                               { return give(statusJson(g_vault.remove(str(d)))); }

// All accounts, without passwords
EXPORT const char* vault_list() {
    string json = "[";
    auto items = g_vault.list();
    for (size_t i = 0; i < items.size(); i++) { json += itemJson(items[i]); if (i + 1 < items.size()) json += ","; }
    return give(json + "]");
}

// One password, only when the user clicks show or copy.
EXPORT const char* vault_reveal(const char* d) {
    const Entry* e = g_vault.find(str(d));
    if (!e) return give("");
    return give("{\"user\":\"" + jsonEscape(e->user) + "\",\"pass\":\"" + jsonEscape(e->pass) + "\"}");
}

// Search as you type (Trie)
EXPORT const char* vault_search(const char* q) {
    auto m = g_vault.search(str(q));
    string json = "[";
    for (size_t i = 0; i < m.size(); i++) { json += "\"" + jsonEscape(m[i]) + "\""; if (i + 1 < m.size()) json += ","; }
    return give(json + "]");
}

// Health check (MinHeap)
EXPORT const char* vault_audit(int k) {
    auto items = g_vault.audit(k < 1 ? 1 : (size_t)k);
    string json = "[";
    for (size_t i = 0; i < items.size(); i++) {
        json += "{\"domain\":\"" + jsonEscape(items[i].domain) + "\",\"score\":" + to_string(items[i].score) +
                ",\"ageDays\":" + to_string(items[i].ageDays) + "}";
        if (i + 1 < items.size()) json += ",";
    }
    return give(json + "]");
}

// Accounts for the website open in the current tab (no passwords)
EXPORT const char* vault_match(const char* domain) {
    string host = normalizeDomain(str(domain));
    auto endsWith = [](const string& s, const string& suf) {
        return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
    };
    string json = "[";
    bool first = true;
    if (!host.empty())
        for (auto& it : g_vault.list())
            if (host == it.domain || endsWith(host, "." + it.domain) || endsWith(it.domain, "." + host)) {
                if (!first) json += ",";
                json += itemJson(it);
                first = false;
            }
    return give(json + "]");
}

// Storage: JavaScript encrypts what vault_serialize() returns, and passes decrypted text to vault_load().
EXPORT const char* vault_serialize()      { return give(g_vault.serialize()); }
EXPORT int         vault_load(const char* t) { return g_vault.load(str(t)); }
EXPORT int         vault_count()          { return (int)g_vault.count(); }
EXPORT void        vault_clear()          { g_vault.clear(); wipe(g_out); }
