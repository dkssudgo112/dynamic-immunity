// Local, label-free count extraction for the transfer diagnostics.
#include <cstdint>
#include <deque>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace std;
using U = uint32_t;
using Key = uint64_t;
struct Line {
  U t, a, b, c, first, last, n, fail;
};
static void check(bool ok) {
  if (!ok)
    throw runtime_error("invalid relation stream");
}
static Key pairkey(U a, U b) { return (Key(a) << 32) | b; }

template <class T> struct Counts {
  unordered_map<T, U> bins;
  U at(T k) const {
    auto p = bins.find(k);
    return p == bins.end() ? 0 : p->second;
  }
  void add(T k, U n, bool remove = false) {
    if (!n)
      return;
    U &v = bins[k];
    if (remove) {
      check(v >= n);
      v -= n;
      if (!v)
        bins.erase(k);
    } else {
      check(n <= 40000000 && v <= 40000000 - n);
      v += n;
    }
  }
};

struct History {
  Counts<U> actor, network, client, bad_net, bad_client;
  Counts<Key> an, ac;
  void apply(const vector<Line> &rows, bool remove) {
    for (auto &r : rows) {
      U s = r.n - r.fail;
      actor.add(r.a, s, remove);
      network.add(r.b, s, remove);
      client.add(r.c, s, remove);
      an.add(pairkey(r.a, r.b), s, remove);
      ac.add(pairkey(r.a, r.c), s, remove);
      bad_net.add(r.b, r.fail, remove);
      bad_client.add(r.c, r.fail, remove);
    }
  }
};

int main(int argc, char **argv) try {
  check(argc == 4);
  U horizon = stoul(argv[3]);
  check(horizon == 21 || horizon == 270);
  ifstream in(argv[1], ios::binary);
  ofstream out(argv[2], ios::binary);
  check(in.good() && out.good());
  deque<vector<Line>> prior;
  History h;
  Line r{};
  U total = 0, peak = 0, expected = 0;
  bool next = bool(in.read(reinterpret_cast<char *>(&r), sizeof r));
  while (next) {
    U t = r.t;
    check(t >= expected && t < 10000);
    expected = t + 1;
    while (!prior.empty() && prior.front().front().t + horizon < t) {
      h.apply(prior.front(), true);
      prior.pop_front();
    }
    Counts<U> failures;
    Counts<Key> local;
    vector<Line> now;
    do {
      check(r.n > 0 && r.fail <= r.n && r.a && r.b && r.c);
      failures.add(r.b, r.fail);
      local.add(pairkey(r.a, r.b), r.fail);
      now.push_back(r);
      next = bool(in.read(reinterpret_cast<char *>(&r), sizeof r));
    } while (next && r.t == t);
    for (auto &x : now) {
      Key ab = pairkey(x.a, x.b);
      U row[] = {h.actor.at(x.a),
                 h.an.at(ab),
                 h.ac.at(pairkey(x.a, x.c)),
                 h.network.at(x.b),
                 h.client.at(x.c),
                 h.bad_net.at(x.b),
                 h.bad_client.at(x.c),
                 failures.at(x.b) - local.at(ab)};
      out.write(reinterpret_cast<char *>(row), sizeof row);
      total++;
    }
    h.apply(now, false);
    prior.emplace_back(std::move(now));
    if (prior.size() > peak)
      peak = prior.size();
  }
  out.close();
  check(in.eof() && in.gcount() == 0 && out.good() && peak <= horizon + 1);
  cout << horizon << " intervals " << total << " rows " << peak
       << " peak batches" << endl;
  return 0;
} catch (...) {
  cerr << "history check failed" << endl;
  return 1;
}
