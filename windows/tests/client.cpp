#include "service/profile.h"
#include <winrt/base.h>
#include <iostream>
int main(int argc,char** argv)try{
 winrt::init_apartment();WSADATA data;require(!WSAStartup(MAKEWORD(2,2),&data),"Winsock");
 require(argc==1,"Unknown test");
 require(otp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",1)=="287082","TOTP");
 require(protect(protect("test",true),false)=="test","DPAPI");
 require(!parseRoute("route 127.0.0.1")&&!parseRoute("route 10.0.0.0 255.0.255.0")&&!parseRoute("route 10.1.0.0 255.255.0.0 net_gateway"),"route guard");
 require(parseRoute("route 10.13.2.1 255.255.0.0")->base==ipv4("10.13.0.0"),"route");
 Profile p;p.id=randomId();p.name="test";p.password="sample";p.remember=true;p.certOnly=true;
 auto raw=p.config(true,"client\ndev tun\nremote vpn.example.com\nredirect-gateway def1\n");
 require(!has(raw,"redirect-gateway"),"default route");
 bool denied=false;try{p.config(true,raw+"up run.exe\n");}catch(...){denied=true;}require(denied,"profile script");
 p.save(raw);auto loaded=Profile::load();require(std::any_of(loaded.begin(),loaded.end(),[&](auto& item){return item.id==p.id&&item.password==p.password&&has(item.config(),"auth-nocache");}),"vault");
 p.remove();return 0;
}catch(std::exception const& e){std::cerr<<e.what()<<std::endl;return 1;}
