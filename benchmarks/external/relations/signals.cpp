// Frozen integer preprocessing of typed relationships, one closed interval at a
// time.
#include <algorithm>
#include <array>
#include <cstdint>
#include <deque>
#include <fstream>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <unordered_map>
#include <vector>

using namespace std;
using U = uint32_t;
using Key = uint64_t;
struct Line {
  U t, a, b, c, first, last, n, fail;
};
struct Triple {
  U a, b, c;
  bool operator==(const Triple &r) const {
    return a == r.a && b == r.b && c == r.c;
  }
};
struct Hash {
  size_t operator()(const Triple &x) const {
    return (Key(x.a) * 0x9e3779b1UL) ^ (Key(x.b) * 0x85ebca6bUL) ^
           (Key(x.c) * 0xc2b2ae35UL);
  }
};
static void check(bool ok) {
  if (!ok)
    throw runtime_error("stream invariant");
}
static Key pairkey(U a, U b) { return (Key(a) << 32) | b; }
static U bits(U x) {
  U n = 0;
  while (x) {
    ++n;
    x >>= 1;
  }
  return n;
}
struct Hit {
  U n = 0, t = 0;
};
template <class T, class K> static auto get(const T &values, K key) {
  auto it = values.find(key);
  return it == values.end() ? typename T::mapped_type{} : it->second;
}
template <class Map, class K> static void change(Map &m, K k, int diff) {
  auto &n = m[k];
  check(n || diff == 1);
  if (!(n += diff))
    m.erase(k);
}
using Counts = unordered_map<U, U>;
using Counters = unordered_map<Key, U>;
struct Relation {
  unordered_map<Key, Hit> history;
  Counts from, to;
  void update(Key key, U t, int diff) {
    Hit &h = history[key];
    check(h.n || diff == 1);
    if (diff == 1) {
      if (!h.n++) {
        ++from[key >> 32];
        ++to[U(key)];
      }
      h.t = t;
    } else if (!--h.n) {
      change(from, U(key >> 32), -1);
      change(to, U(key), -1);
      history.erase(key);
    }
  }
};
struct Snapshot {
  U t;
  vector<U> users;
  vector<Key> ab, ac, bc;
  vector<Triple> routes;
};
struct Memory {
  deque<Snapshot> past;
  Relation ab, ac, bc;
  unordered_map<U, Hit> users;
  unordered_map<Triple, U, Hash> routes;
  void apply(const Snapshot &s, int diff) {
    for (auto a : s.users) {
      Hit &h = users[a];
      check(h.n || diff == 1);
      if (diff > 0) {
        h.t = s.t;
        ++h.n;
      } else if (!--h.n)
        users.erase(a);
    }
    for (auto k : s.ab)
      ab.update(k, s.t, diff);
    for (auto k : s.ac)
      ac.update(k, s.t, diff);
    for (auto k : s.bc)
      bc.update(k, s.t, diff);
    for (auto &k : s.routes)
      change(routes, k, diff);
  }
};
struct Current {
  U x = 0, y = 0, n = 0, xx = 0, yy = 0, nn = 0;
};
struct Recent {
  Counts user, origin, people;
  Counters at, received;
  void add(const Line &x, int diff) {
    change(user, x.a, diff);
    change(origin, x.b, diff);
    change(received, pairkey(x.a, x.c), diff);
    auto k = pairkey(x.a, x.b);
    change(at, k, diff);
    if ((diff == 1 && get(at, k) == 1) || (diff == -1 && !get(at, k)))
      change(people, x.b, diff);
  }
};

static void frame(const vector<Line> &rows, Memory &mem, ofstream &out) {
  U t = rows.front().t;
  while (!mem.past.empty() && mem.past.front().t + 21 < t) {
    mem.apply(mem.past.front(), -1);
    mem.past.pop_front();
  }
  Snapshot s{};
  s.t = t;
  unordered_map<U, Current> user, origin, dest;
  Counters ab, ac, bc;
  for (auto &r : rows) {
    check(r.t == t && r.a && r.b && r.c && r.n && r.n >= r.fail &&
          r.first <= r.last && r.last < 28800);
    Current &a = user[r.a];
    Current &b = origin[r.b];
    Current &c = dest[r.c];
    if (!a.n++)
      s.users.push_back(r.a);
    Triple key{r.a, r.b, r.c};
    s.routes.push_back(key);
    a.nn += !mem.routes.count(key);
    Key i = pairkey(r.a, r.b), j = pairkey(r.a, r.c), k = pairkey(r.b, r.c);
    if (!ab[i]++) {
      s.ab.push_back(i);
      ++a.x;
      ++b.x;
      if (!mem.ab.history.count(i)) {
        ++a.xx;
        ++b.xx;
      }
    }
    if (!ac[j]++) {
      s.ac.push_back(j);
      ++a.y;
      ++c.x;
      if (!mem.ac.history.count(j)) {
        ++a.yy;
        ++c.xx;
      }
    }
    if (!bc[k]++) {
      s.bc.push_back(k);
      ++b.y;
      ++c.y;
      if (!mem.bc.history.count(k))
        ++b.yy;
    }
  }
  vector<size_t> order(rows.size());
  iota(order.begin(), order.end(), 0);
  sort(order.begin(), order.end(),
       [&](size_t x, size_t y) { return rows[x].first < rows[y].first; });
  using Output = array<uint16_t, 36>;
  vector<Output> features(rows.size());
  size_t start = 0, end = 0;
  Recent active;
  for (auto i : order) {
    const auto &r = rows[i];
    while (end < rows.size() && rows[order[end]].first < r.first)
      active.add(rows[order[end++]], 1);
    while (start < end && rows[order[start]].first + 3600 < r.first)
      active.add(rows[order[start++]], -1);
    auto &a = user.at(r.a);
    auto &b = origin.at(r.b);
    auto &c = dest.at(r.c);
    Hit u = get(mem.users, r.a), p = get(mem.ab.history, pairkey(r.a, r.b)),
        q = get(mem.ac.history, pairkey(r.a, r.c));
    auto gap = [&](Hit h) -> U { return h.n ? t - h.t : 22; };
    U vector[] = {bits(r.n),
                  bits(r.fail),
                  (r.last - r.first) / 60,
                  a.x,
                  a.y,
                  a.n,
                  a.xx,
                  a.yy,
                  a.nn,
                  b.x,
                  b.y,
                  b.xx,
                  b.yy,
                  c.x,
                  c.y,
                  c.xx,
                  u.n,
                  get(mem.ab.from, r.a),
                  get(mem.ac.from, r.a),
                  get(mem.ab.to, r.b),
                  get(mem.ac.to, r.c),
                  get(mem.bc.history, pairkey(r.b, r.c)).n,
                  get(mem.bc.history, pairkey(r.c, r.b)).n,
                  p.n,
                  q.n,
                  get(mem.routes, Triple{r.a, r.b, r.c}),
                  gap(u),
                  gap(p),
                  gap(q),
                  get(mem.bc.from, r.b),
                  get(active.user, r.a),
                  get(active.people, r.b),
                  get(active.origin, r.b),
                  get(active.received, pairkey(r.a, r.b)),
                  get(active.at, pairkey(r.a, r.b)),
                  r.n - r.fail > 0 ? 1u : 0u};
    static_assert(size(vector) == 36);
    for (size_t j = 0; j < 36; j++)
      features[i][j] = uint16_t(min(vector[j], 65535u));
  }
  out.write(reinterpret_cast<char *>(features.data()),
            features.size() * sizeof(Output));
  check(out.good());
  mem.apply(s, 1);
  mem.past.push_back(std::move(s));
}

int main(int argc, char **argv) try {
  check(argc == 3 && sizeof(Line) == 32);
  ifstream in(argv[1], ios::binary);
  ofstream out(argv[2], ios::binary);
  check(in.good() && out.good());
  Memory history;
  vector<Line> rows;
  Line r{};
  size_t peak = 0, windows = 0, total = 0;
  while (in.read(reinterpret_cast<char *>(&r), sizeof(Line))) {
    if (!rows.empty() && rows.front().t != r.t) {
      check(r.t > rows.front().t);
      frame(rows, history, out);
      peak = max(peak, history.routes.size());
      ++windows;
      rows.clear();
    }
    check(rows.size() < 2000000);
    rows.push_back(r);
    ++total;
  }
  check(!rows.empty() && in.eof() && in.gcount() == 0);
  frame(rows, history, out);
  ++windows;
  out.close();
  check(out.good());
  cout << windows << " windows " << total << " groups "
       << max(peak, history.routes.size()) << " peak recent links" << endl;
  return 0;
} catch (...) {
  cerr << "invalid grouped stream" << endl;
  return 2;
}
