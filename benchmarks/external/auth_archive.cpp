// Stream the pinned, compressed authentication file into disposable, pseudonymous counts.
// No labels, network, or model calls. Run only via auth_prepare.py in a fresh private directory.
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <zlib.h>

using namespace std;
using Counts = array<uint32_t, 2>;
using Table = unordered_map<uint64_t, Counts>;
constexpr unsigned bits = 20;
constexpr uint64_t mask = (1U << bits) - 1;

static void check(bool ok) {
    if (!ok) throw runtime_error("invalid authentication archive or output");
}

struct Dictionary {
    unordered_map<string, uint32_t> ids;
    uint64_t add(string_view label) {
        auto item = ids.try_emplace(string(label), uint32_t(ids.size() + 1));
        check(item.first->second <= mask);
        return item.first->second;
    }
};

static void write_window(ofstream& out, int window, const Table& rows) {
    vector<uint64_t> keys;
    keys.reserve(rows.size());
    for (auto& row : rows) keys.push_back(row.first);
    sort(keys.begin(), keys.end());
    for (auto key : keys) {
        const auto& stats = rows.at(key);
        out << window << '\t' << (key >> (2 * bits)) << '\t' << ((key >> bits) & mask) << '\t'
            << (key & mask) << '\t' << stats[0] << '\t' << stats[1] << '\n';
    }
    check(out.good());
}

int main(int argc, char** argv) try {
    check(argc == 4);
    auto file = gzopen(argv[1], "rb");
    check(file && gzbuffer(file, 1 << 20) == 0);
    Dictionary people, machines;
    ofstream out(argv[2]), lookup(argv[3]);
    array<char, 2048> buffer;
    map<int, Table> windows;
    uint64_t total = 0, used = 0;
    int last = -1;
    while (gzgets(file, buffer.data(), buffer.size())) {
        string_view line(buffer.data());
        check(!line.empty() && line.back() == '\n');
        line.remove_suffix(1);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        array<string_view, 9> fields;
        for (unsigned i = 0; i < 8; ++i) {
            auto comma = line.find(',');
            check(comma != string_view::npos);
            fields[i] = line.substr(0, comma);
            line.remove_prefix(comma + 1);
        }
        fields[8] = line;
        int ts = 0;
        const auto t = fields[0];
        auto parsed = from_chars(t.data(), t.data() + t.size(), ts);
        check(parsed.ec == errc() && parsed.ptr == t.data() + t.size() && ts >= 1 && ts <= 58 * 86400);
        int bin = (ts - 1) / 28800;
        ++total;
        // Accept out-of-order rows within a day. Refuse older rows instead of rewinding history.
        check(bin >= last - 3);
        if (bin > last) {
            last = bin;
            while (!windows.empty() && windows.begin()->first < last - 3) {
                write_window(out, windows.begin()->first, windows.begin()->second);
                windows.erase(windows.begin());
            }
            if (bin % 12 == 0) cerr << "window " << bin << ", records " << total << '\n';
        }
        const auto user = fields[1], src = fields[3], dst = fields[4];
        if (user.size() < 3 || user[0] != 'U' || user[1] < '0' || user[1] > '9' ||
            user.find('@') == string_view::npos || src == dst || src == "?" || dst == "?") continue;
        if (fields[8] != "Success" && fields[8] != "Fail") continue;
        uint64_t person = people.add(user);
        uint64_t origin = machines.add(src);
        uint64_t target = machines.add(dst);
        auto& stats = windows[bin][(person << (2 * bits)) | (origin << bits) | target];
        ++stats[fields[8] == "Fail"];
        ++used;
    }
    check(gzeof(file) && gzclose(file) == Z_OK);
    for (const auto& [index, rows] : windows) write_window(out, index, rows);
    for (const auto& [account, index] : people.ids) lookup << account << '\t' << index << '\n';
    out.close();
    lookup.close();
    check(out.good() && lookup.good());
    cout << total << ' ' << used << ' ' << last << '\n';
    return 0;
} catch (const exception& error) {
    cerr << error.what() << '\n';
    return 1;
}
