// Pinned public evidence only. Repeated contacts share a review record.
// Truth is written separately and never used by the grouping operation.
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <zlib.h>

using namespace std;
using U = uint32_t;
using Key = uint64_t;
constexpr U Width = 28800, Bits = 21, Mask = (1u << Bits) - 1;
static void check(bool ok) {
  if (!ok)
    throw runtime_error("invalid input or output");
}
U number(string_view s) {
  U n = 0;
  auto r = from_chars(s.data(), s.data() + s.size(), n);
  check(r.ec == errc() && r.ptr == s.data() + s.size() && n > 0 &&
        n <= 58 * 86400);
  return n;
}
struct Intern {
  unordered_map<string, U> ids;
  U code(string_view v) {
    auto p = ids.try_emplace(string(v), U(ids.size() + 1));
    check(p.first->second <= Mask);
    return p.first->second;
  }
  U lookup(const string &s) const {
    auto p = ids.find(s);
    return p == ids.end() ? 0 : p->second;
  }
};
struct Stats {
  U first = Width, last = 0, total = 0, fail = 0;
};
struct Stream {
  ofstream out;
  Intern accounts, hosts;
  map<U, unordered_map<Key, Stats>> buckets;
  Key seen = 0, groups = 0;
  explicit Stream(const string &p) : out(p, ios::binary) { check(out.good()); }
  void add(U t, U offset, string_view actor, string_view source,
           string_view dest, bool fail) {
    U u = accounts.code(actor);
    U a = hosts.code(source);
    U b = hosts.code(dest);
    auto k = (Key(u) << (Bits * 2)) | (Key(a) << Bits) | b;
    auto &v = buckets[t][k];
    v.first = min(v.first, offset);
    v.last = max(v.last, offset);
    ++v.total;
    v.fail += fail;
    ++seen;
  }
  void advance(int earliest) {
    while (!buckets.empty() && int(buckets.begin()->first) < earliest) {
      auto it = buckets.begin();
      vector<Key> keys;
      for (auto &row : it->second)
        keys.push_back(row.first);
      sort(keys.begin(), keys.end());
      for (Key k : keys) {
        const auto &v = it->second.at(k);
        U row[] = {it->first,
                   U(k >> (Bits * 2)),
                   U((k >> Bits) & Mask),
                   U(k & Mask),
                   v.first,
                   v.last,
                   v.total,
                   v.fail};
        out.write(reinterpret_cast<char *>(row), sizeof(row));
      }
      groups += keys.size();
      buckets.erase(it);
      check(out.good());
    }
  }
  void finish() {
    advance(175);
    out.close();
    check(out.good());
  }
};

struct Mark {
  string who, left, right;
  bool source_hit = false, dest_hit = false;
};
using Fields = array<string_view, 9>;

template <class Visitor>
void read_file(const string &path, int width, Visitor visit) {
  auto in = gzopen(path.c_str(), "rb");
  check(in && gzbuffer(in, 1 << 20) == 0);
  array<char, 8192> line{};
  while (gzgets(in, line.data(), line.size())) {
    string_view v(line.data());
    check(!v.empty() && v.back() == '\n');
    v.remove_suffix(1);
    if (!v.empty() && v.back() == '\r')
      v.remove_suffix(1);
    Fields f{};
    for (int i = 0; i < width - 1; i++) {
      auto pos = v.find(',');
      check(pos != string_view::npos);
      f[i] = v.substr(0, pos);
      v.remove_prefix(pos + 1);
    }
    f[width - 1] = v;
    if (!visit(f))
      break;
  }
  int err = 0;
  gzerror(in, &err);
  check(err == Z_OK || err == Z_STREAM_END);
  check(gzclose(in) == Z_OK);
}

int main(int argc, char **argv) try {
  check(argc == 4);
  uint32_t one = 1;
  check(*reinterpret_cast<unsigned char *>(&one) == 1);
  string input = string(argv[1]) + "/", root = string(argv[2]) + "/";
  int stop = stoi(argv[3]);
  check(stop == 30 || stop == 174);
  unordered_map<U, vector<Mark>> by_second;
  read_file(input + "redteam.txt.gz", 4, [&](const Fields &f) {
    auto ts = number(f[0]);
    if (int((ts - 1) / Width) < stop)
      by_second[ts].push_back({string(f[1]), string(f[2]), string(f[3])});
    return true;
  });
  Stream legacy(root + "legacy.bin"), remote(root + "remote.bin");
  int latest = -1;
  U second = 0;
  vector<Mark> *matches = nullptr;
  Key scanned = 0, distinct_accounts = 0;
  read_file(input + "auth.txt.gz", 9, [&](const Fields &f) {
    U ts = number(f[0]), w = (ts - 1) / Width, offset = (ts - 1) % Width;
    check(int(w) >= latest - 3);
    if (int(w) >= stop + 3)
      return false;
    if (int(w) >= stop)
      return true;
    if (int(w) > latest) {
      latest = int(w);
      legacy.advance(latest - 3);
      remote.advance(latest - 3);
    }
    ++scanned;
    if (f[3] == f[4])
      return true;
    if (f[7] == "LogOn") {
      remote.add(w, offset, f[2], f[3], f[4], f[8] == "Fail");
      distinct_accounts += f[1] != f[2];
      if (ts != second) {
        second = ts;
        auto p = by_second.find(ts);
        matches = p == by_second.end() ? nullptr : &p->second;
      }
      if (matches)
        for (auto &m : *matches)
          if (m.left == f[3] && m.right == f[4]) {
            m.dest_hit |= m.who == f[2];
            m.source_hit |= m.who == f[1];
          }
    }
    if (f[1].size() >= 3 && f[1][0] == 'U' && f[1][1] >= '0' &&
        f[1][1] <= '9' && f[1].find('@') != string_view::npos && f[3] != "?" &&
        f[4] != "?" && (f[8] == "Success" || f[8] == "Fail"))
      legacy.add(w, offset, f[1], f[3], f[4], f[8] == "Fail");
    return true;
  });
  legacy.finish();
  remote.finish();
  check(latest == stop - 1);
  if (stop == 174)
    check(scanned == 1051430459 && legacy.seen == 145019008 &&
          legacy.groups == 10588963);
  ofstream marks(root + "marks.tsv");
  vector<U> times;
  for (auto &p : by_second)
    times.push_back(p.first);
  sort(times.begin(), times.end());
  for (auto ts : times)
    for (auto &m : by_second.at(ts)) {
      marks << ts << ' ' << legacy.accounts.lookup(m.who) << ' '
            << remote.accounts.lookup(m.who) << ' '
            << remote.hosts.lookup(m.left) << ' '
            << remote.hosts.lookup(m.right) << ' ' << int(m.source_hit) << ' '
            << int(m.dest_hit) << '\n';
    }
  marks.close();
  check(marks.good());
  cout << scanned << ' ' << legacy.seen << ' ' << legacy.groups << ' '
       << remote.seen << ' ' << remote.groups << ' ' << distinct_accounts
       << endl;
  return 0;
} catch (...) {
  cerr << "cannot verify login input" << endl;
  return 1;
}
