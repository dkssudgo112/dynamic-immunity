// Bounded retrospective join for published aliases. No external identifiers in the report.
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

constexpr uint64_t BITS = 20, MASK=(1u<<BITS)-1;
constexpr int WINDOWS=174, WIDTH=28800;
using Fields=array<string_view,9>;
using U64=uint64_t;
static void checked(bool ok,int line) {
    if(!ok) {
        cerr<<"input check at line "<<line<<endl;
        throw runtime_error("invalid input shape or clock");
    }
}
#define guard(x) checked((x),__LINE__)
static unsigned number(string_view s) {
    unsigned x=0;
    auto r=from_chars(s.data(),s.data()+s.size(),x);
    guard(r.ec==errc() && r.ptr==s.data()+s.size());
    return x;
}
static bool user(string_view s) {
    return s.size()>=3 && s[0]=='U' && s[1]>='0' && s[1]<='9' && s.find('@')!=string_view::npos;
}
struct Names {
    unordered_map<string,unsigned> ids;
    unsigned get(string_view s){
        auto x=ids.try_emplace(string(s),unsigned(ids.size()+1));
        guard(x.first->second<=MASK);
        return x.first->second;
    }
};
// Some valid endpoint aliases do not have a numeric suffix. Preserve
// exact equality for every nonmissing alias across all four sources.
static U64 machine(string_view value) {
    static Names computers;
    if (value.empty() || value=="?") return 0;
    return computers.get(value);
}
struct Observations {
    array<vector<U64>,WINDOWS> keys;
    void add(int t,U64 x,U64 y) {
        if(t>=0 && t<WINDOWS && x && y) keys[t].push_back((x<<BITS)|y);
    }
    bool has(int t,U64 a,U64 b) const {
        auto& v=keys[t];
        return binary_search(v.begin(),v.end(),(a<<BITS)|b);
    }
    void finish(){
        for(auto& v:keys) {
            sort(v.begin(),v.end());
            v.erase(unique(v.begin(),v.end()),v.end());
            v.shrink_to_fit();
        }
    }
};
template<class F>
static U64 readrows(const string &path,int columns,F visit) {
    gzFile in=gzopen(path.c_str(),"rb");
    guard(in && gzbuffer(in,1<<20)==0);
    U64 count=0;
    array<char,8192> line{};
    while(gzgets(in,line.data(),line.size())) {
        string_view x(line.data());
        guard(x.size() && x.back()=='\n');
        x.remove_suffix(1);
        if(!x.empty() && x.back()=='\r') x.remove_suffix(1);
        Fields fields{};
        for(int j=0;j<columns-1;++j){
            auto pos=x.find(',');
            guard(pos!=string_view::npos);
            fields[j]=x.substr(0,pos);
            x.remove_prefix(pos+1);
        }
        fields[columns-1]=x;
        guard(x.find(',')==string_view::npos);
        ++count;
        visit(fields);
    }
    guard(gzeof(in) && gzclose(in)==Z_OK);
    return count;
}
int main(int argc,char** argv) try {
    guard(argc==3);
    string dir=string(argv[1])+"/";
    Observations dns,net,proc;
    Names pnames,actors;
    auto q=readrows(dir+"dns.txt.gz",3,[&](const Fields& f){
        dns.add((int(number(f[0]))-1)/WIDTH,machine(f[1]),machine(f[2]));
    });
    dns.finish();
    cerr<<"dns "<<q<<endl;
    auto flows=readrows(dir+"flows.txt.gz",9,[&](const Fields& f){
        U64 stop=U64(number(f[0]))+number(f[1]);
        if(stop>0 && stop<=U64(WIDTH*WINDOWS)) net.add(int((stop-1)/WIDTH),machine(f[2]),machine(f[4]));
    });
    net.finish();
    cerr<<"flows "<<flows<<endl;
    auto processes=readrows(dir+"proc.txt.gz",5,[&](const Fields& f){
        if(user(f[1])) proc.add((int(number(f[0]))-1)/WIDTH,pnames.get(f[1]),machine(f[2]));
    });
    proc.finish();
    cerr<<"proc "<<processes<<endl;
    ofstream out(argv[2]);
    guard(out.good());
    U64 used=0,total=0,summaries=0;
    int latest=-1;
    map<int,vector<U64>> windows;
    vector<unsigned> lookup(1,0);
    auto emit=[&](){
        auto it=windows.begin();
        int t=it->first;
        auto &v=it->second;
        sort(v.begin(),v.end());
        v.erase(unique(v.begin(),v.end()),v.end());
        total+=v.size();
        map<unsigned,array<unsigned,8>> grouped;
        for(auto k:v) {
            unsigned a=k>>(BITS*2);
            U64 s=(k>>BITS)&MASK,d=k&MASK;
            unsigned m=unsigned(dns.has(t,s,d))+2*unsigned(net.has(t,s,d))+4*unsigned(proc.has(t,lookup.at(a),d));
            ++grouped[a][m];
        }
        for(auto& x:grouped){
            out<<t<<' '<<x.first;
            for(auto z:x.second) out<<' '<<z;
            out<<'\n';
            ++summaries;
        }
        guard(out.good());
        windows.erase(it);
    };
    auto auth=readrows(dir+"auth.txt.gz",9,[&](const Fields& f){
        int sec=number(f[0]);
        guard(sec>=1 && sec<=WIDTH*WINDOWS);
        int t=(sec-1)/WIDTH;
        guard(t>=latest-3);
        if(t>latest) {
            latest=t;
            while(!windows.empty() && windows.begin()->first<t-3) emit();
            if(t%30==0) cerr<<"shift "<<t<<endl;
        }
        if(!user(f[1])||f[3]==f[4]||f[3]=="?"||f[4]=="?"||(f[8]!="Success" && f[8]!="Fail")) return;
        auto id=actors.get(f[1]);
        if(id==lookup.size()){
            auto item=pnames.ids.find(string(f[1]));
            lookup.push_back(item==pnames.ids.end()?0:item->second);
        }
        auto s=machine(f[3]),d=machine(f[4]);
        guard(s && d);
        windows[t].push_back((U64(id)<<(BITS*2))|(s<<BITS)|d);
        ++used;
    });
    while(!windows.empty()) emit();
    out.close();
    guard(out.good());
    guard(auth==1051430459 && used==145019008 && latest==173 && summaries==1143039);
    cout<<auth<<" "<<used<<" "<<total<<" "<<summaries<<" "<<q<<" "<<flows<<" "<<processes<<endl;
    return 0;
} catch (...) {
    cerr<<"cannot validate LANL inputs"<<endl;
    return 1;
}
