// Parse known fields of pinned public synthetic exports. Input is five CSV
// streams. File paths, identities, message text and domain strings never leave
// this process.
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
#include <tuple>
#include <unordered_map>
#include <vector>

using namespace std;
using U = uint32_t;
using Key = uint64_t;
using Text = string_view;
using Columns = array<Text, 16>;
using Values = array<Key, 16>;
static void check(bool ok) {
  if (!ok)
    throw runtime_error("source format");
}
static U number(Text s) {
  U n = 0;
  auto r = from_chars(s.data(), s.data() + s.size(), n);
  check(r.ec == errc() && r.ptr == s.data() + s.size());
  return n;
}
// Equality tokens are private to this conversion and not privacy-preserving
// aliases.
static Key token(Text s, Key h = 14695981039346656037ULL) {
  for (unsigned char c : s)
    h = (h ^ c) * 1099511628211ULL;
  return h;
}
static U stamp(Text date) {
  check(date.size() == 19 && date[2] == '/' && date[5] == '/' &&
        date[10] == ' ' && date[13] == ':' && date[16] == ':');
  unsigned y = number(date.substr(6, 4)), m = number(date.substr(0, 2)),
           d = number(date.substr(3, 2));
  unsigned h = number(date.substr(11, 2)), mi = number(date.substr(14, 2)),
           s = number(date.substr(17, 2));
  check(y >= 2008 && y <= 2030 && m >= 1 && m <= 12 && d >= 1 && d <= 31 &&
        h < 24 && mi < 60 && s < 60);
  constexpr int offsets[] = {0,   31,  59,  90,  120, 151,
                             181, 212, 243, 273, 304, 334};
  U days = 365 * (y - 1970) + (y - 1969) / 4 + offsets[m - 1] + d - 1 +
           int(m > 2 && y % 4 == 0);
  return days * 86400 + h * 3600 + mi * 60 + s;
}
static Columns fields(Text line, int count) {
  Columns a{};
  for (int i = 0; i < count; i++) {
    auto comma = line.find(',');
    check(comma != Text::npos || i == count - 1);
    a[i] = line.substr(0, comma);
    if (comma != Text::npos)
      line.remove_prefix(comma + 1);
  }
  return a;
}
static bool external(Text s) {
  while (!s.empty()) {
    auto end = s.find(';');
    Text value = s.substr(0, end);
    auto pos = value.rfind('@');
    if (pos != Text::npos && value.substr(pos + 1) != "dtaa.com")
      return true;
    if (end == Text::npos)
      break;
    s.remove_prefix(end + 1);
  }
  return false;
}
static Text domain(Text url) {
  auto pos = url.find("://");
  if (pos != Text::npos)
    url.remove_prefix(pos + 3);
  auto end = url.find_first_of("/:?#");
  return url.substr(0, end);
}
struct Action {
  Key pc;
  U second, kind;
  bool operator<(const Action &v) const {
    return tie(second, pc, kind) < tie(v.second, v.pc, v.kind);
  }
};
struct Day {
  Values values{};
  vector<Key> machines;
  vector<Action> actions;
  void add(Key pc) {
    if (find(machines.begin(), machines.end(), pc) == machines.end())
      machines.push_back(pc);
  }
};
struct Person {
  map<U, Day> days;
  unordered_map<Key, U> sites;
  void output(Key id, ostream &file) {
    for (auto &z : sites)
      ++days.at(z.second).values[11];
    unordered_map<Key, U> prior;
    for (auto &pair : days) {
      U t = pair.first;
      auto &day = pair.second;
      auto &x = day.values;
      x[2] = day.machines.size();
      sort(day.actions.begin(), day.actions.end());
      // Process tied timestamps together. Never impose an order across sensors
      // in one second.
      unordered_map<Key, array<U, 4>> seen;
      for (size_t i = 0, j = 0; i < day.actions.size(); i = j) {
        for (; j < day.actions.size() &&
               day.actions[i].second == day.actions[j].second;
             j++) {
          auto &e = day.actions[j];
          auto &marks = seen[e.pc];
          auto after = [&](U k) {
            return marks[k] && marks[k] + 3600 >= e.second + 1;
          };
          if (e.kind == 0)
            x[3] += (!prior.count(e.pc) || prior.at(e.pc) + 60 < t);
          if (e.kind == 1) {
            x[12] += after(0);
            x[14] += after(3);
          }
          if (e.kind == 2)
            x[13] += after(1);
          if (e.kind == 3)
            x[15] += after(2);
        }
        for (auto k = i; k < j; k++) {
          auto &e = day.actions[k];
          auto &marks = seen[e.pc];
          if (e.kind < 3)
            marks[e.kind] = e.second + 1;
          if (e.kind == 0 && (e.second < 7 * 3600 || e.second >= 19 * 3600))
            marks[3] = e.second + 1;
        }
      }
      for (auto &e : day.actions)
        if (e.kind == 0)
          prior[e.pc] = t;
      Key row[18] = {t, id};
      for (int k = 0; k < 16; k++)
        row[k + 2] = min<Key>(65535, x[k]);
      file.write(reinterpret_cast<const char *>(row), sizeof(row));
    }
  }
};
struct Identities {
  unordered_map<Key, string> values;
  Key intern(Text s) {
    check(!s.empty() && s.size() <= 128);
    Key k = token(s);
    auto it = values.find(k);
    if (it == values.end())
      values.emplace(k, s);
    else
      check(it->second == s);
    return k;
  }
};
static void line_end(string &line) {
  if (!line.empty() && line.back() == '\r')
    line.pop_back();
  check(line.size() < 8 * 1024 * 1024);
}
int main(int argc, char **argv) try {
  ios::sync_with_stdio(false);
  cin.tie(nullptr);
  uint32_t little = 1;
  check(argc == 2 && *reinterpret_cast<unsigned char *>(&little) == 1);
  string base = string(argv[1]) + "/";
  ofstream tags(base + "tags.bin", ios::binary),
      out(base + "daily.bin", ios::binary);
  check(tags.good() && out.good());
  map<string, Key> volumes;
  map<Key, Person> people;
  Identities accounts, machines;
  string name, line;
  while (getline(cin, name)) {
    check(!volumes.count(name));
    check(name == "logon" || name == "device" || name == "file" ||
          name == "email" || name == "http");
    check(bool(getline(cin, line)));
    line_end(line);
    check(line.rfind("id,date,user,pc,", 0) == 0);
    int count = int(std::count(line.begin(), line.end(), ',')) + 1;
    check(count >= 5 && count < 16);
    Columns header = fields(line, count);
    map<string, int> indexes;
    for (int i = 0; i < count; i++)
      indexes.emplace(string(header[i]), i);
    auto col = [&](string k) {
      auto p = indexes.find(k);
      return p == indexes.end() ? 0 : p->second;
    };
    int activity = col("activity"), to_media = col("to_removable_media"),
        size = col("size"), attachments = col("attachments");
    bool mail = name == "email", site = name == "http", login = name == "logon",
         attach = name == "device";
    if (mail)
      check(size && attachments && col("to") == 4 && col("cc") == 5 &&
            col("bcc") == 6);
    if (site)
      check(col("url") == 4);
    if (login || attach)
      check(activity);
    int width = site              ? 5
                : mail            ? attachments + 1
                : login || attach ? activity + 1
                : to_media        ? to_media + 1
                                  : 5;
    Key salt = token(name + "|");
    Key &n = volumes[name];
    Key last_user = 0;
    U last_day = 0;
    Person *person = nullptr;
    Day *day = nullptr;
    while (getline(cin, line)) {
      line_end(line);
      if (line.empty())
        break;
      Columns a = fields(line, width);
      Key who = accounts.intern(a[2]), pc = machines.intern(a[3]);
      U ts = stamp(a[1]), t = ts / 86400, second = ts % 86400;
      bool late = second < 7 * 3600 || second >= 19 * 3600;
      if (!day || who != last_user || last_day != t) {
        person = &people[who];
        day = &person->days[t];
        last_user = who;
        last_day = t;
      }
      day->add(pc);
      Values &v = day->values;
      check(a[4].data() > line.data());
      Key tag = token(Text(line.data(), a[4].data() - line.data() - 1), salt);
      tags.write(reinterpret_cast<const char *>(&tag), sizeof tag);
      ++n;
      if (site) {
        Text d = domain(a[4]);
        if (!d.empty()) {
          auto entry = person->sites.emplace(token(d), t);
          if (!entry.second)
            entry.first->second = min(t, entry.first->second);
        }
      } else if (login) {
        if (a[activity] == "Logon") {
          ++v[0];
          v[1] += late;
          day->actions.push_back({pc, second, 0});
        } else
          check(a[activity] == "Logoff");
      } else if (attach) {
        if (a[activity] == "Connect") {
          ++v[4];
          v[5] += late;
          day->actions.push_back({pc, second, 1});
        } else
          check(a[activity] == "Disconnect");
      } else if (mail) {
        if (activity && a[activity] != "Send") {
          check(a[activity] == "Receive");
          continue;
        }
        if (external(a[4]) || external(a[5]) || external(a[6])) {
          ++v[8];
          v[9] +=
              activity ? !a[attachments].empty() : number(a[attachments]) > 0;
          v[10] += (Key(number(a[size])) + 1023) / 1024;
          day->actions.push_back({pc, second, 3});
        }
      } else {
        if (to_media && a[to_media] != "True") {
          check(a[to_media] == "False");
          continue;
        }
        ++v[6];
        v[7] += late;
        day->actions.push_back({pc, second, 2});
      }
    }
    check(n);
  }
  check(cin.eof() && volumes.size() == 5);
  for (auto &q : people)
    q.second.output(q.first, out);
  tags.close();
  out.close();
  check(tags.good() && out.good());
  for (auto v : volumes)
    cout << v.first << " " << v.second << endl;
  return 0;
} catch (...) {
  cerr << "unsupported input stream" << endl;
  return 1;
}
