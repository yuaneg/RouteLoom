import Foundation
import Security

@main struct CleanupTests {
    static func main()throws{
        let names=try Profile.parseDomains("*.Corp.example,corp.example.，git.alt.example")
        precondition(names == ["*.corp.example","corp.example","git.alt.example"])
        for invalid in ["*","*.com","bad..example","https://corp.example","192.168.0.1"]{
            precondition((try? Profile.parseDomains(invalid)) == nil)
        }
        var shared=Profile()
        let healthy = try Profile.parseHealthTarget(" 172.31.2.3:0443 ")
        precondition(healthy == "172.31.2.3:443")
        for invalid in ["172.32.0.1:443", "192.169.0.1:443", "10.2.4.6:0", "host:443", "10.1.2.3", "10.1.2.3:65536", "127.0.0.1:53"] {
            precondition((try? Profile.parseHealthTarget(invalid)) == nil)
        }
        shared.healthTarget=healthy
        let decoded = try JSONDecoder().decode(Profile.self, from:shared.payload())
        precondition(decoded.healthTarget == healthy)
        shared.keyCredential="shared"
        precondition(Vault.retired(["shared","unused"], keeping:[shared]) == ["unused"])
        let eventJSON = #"{"kind":"online","message":"utun8","network":{"interface":"utun8","routes":["10.135.0.0/16","10.135.7.1"],"servers":["10.135.0.53"],"domains":["corp.test"],"full":false}}"#
        let event = try JSONDecoder().decode(EngineEvent.self, from:Data(eventJSON.utf8))
        var line = LineRuntime()
        line.receive(EngineEvent(kind:.error, message:"授权取消或安装失败", network:nil))
        precondition(line.needsHelperHelp)
        line.receive(EngineEvent(kind:.error, message:"网络助手未启动", network:nil))
        precondition(line.needsHelperHelp)
        line.receive(EngineEvent(kind:.error, message:"身份验证失败，请检查账号或凭据", network:nil))
        precondition(!line.needsHelperHelp)
        precondition(Cleanup.helperGuide.contains("sudo launchctl kickstart -k system/" + AppIdentity.helper))
        precondition(Cleanup.helperGuide.contains(Cleanup.helperPaths[0]))
        precondition(Cleanup.helperGuide.contains(Cleanup.helperChecks))
        precondition(!Cleanup.helperChecks.contains("sudo") && !Cleanup.helperChecks.contains("-d "))
        line.receive(event)
        precondition(line.state == "已连接" && line.since != nil)
        precondition(line.network?.match("10.135.7.1") == "10.135.7.1")
        precondition(line.network?.match("10.135.8.1") == "10.135.0.0/16")
        precondition(line.network?.match("10.136.8.1") == nil)
        let since=line.since
        for (kind, title) in [(EngineEvent.Kind.checking,"检测中"),(.degraded,"网络异常"),(.online,"已连接")] {
            line.receive(EngineEvent(kind:kind,message:"detail",network:event.network))
            precondition(line.state == title && line.since == since && line.network?.interface == "utun8")
            precondition(line.details == "detail")
        }
        line.receive(EngineEvent(kind:.noRoutes,message:"无匹配路由",network:nil))
        precondition(line.state == "无可用路由" && line.network == nil)
        line.receive(EngineEvent(kind:.retry, message:"retrying", network:nil))
        precondition(line.state == "等待重连" && line.network == nil && line.since == nil)
        let loopback = try NetworkDiagnosis.lookup("127.0.0.1")
        precondition(loopback.first?.interface == "lo0")
        precondition((try? NetworkDiagnosis.lookup("https://corp.example")) == nil)
        print("Network status / CIDR matching / loopback diagnosis PASS")
        var smart=Profile()
        smart.smartDNS=true
        smart.dnsOnlyDomains=try Profile.parseDNSDomains("Corp.Example, internal.example.")
        let fields=try JSONSerialization.jsonObject(with:smart.payload()) as! [String:Any]
        precondition(fields["smartDNS"] as? Bool == true)
        precondition(fields["inspectAllDNS"] as? Bool == true && smart.proxyDomains == nil)
        precondition(fields["proxyDomains"] as? [String] == ["*.300.cn"])
        precondition(fields["multiVPNDNS"] as? Bool == true)
        precondition(fields["externalDNS"] as? Bool == true)
        precondition(fields["dnsOnlyDomains"] as? [String] == ["corp.example","internal.example"])
        precondition((try? Profile.parseDNSDomains("*.corp.example")) == nil)
        smart.multiVPNDNS=false
        let off=try JSONSerialization.jsonObject(with:smart.payload()) as! [String:Any]
        precondition(off["multiVPNDNS"] as? Bool == true && off["dnsOnlyDomains"] as? [String] == smart.dnsOnlyDomains)
        precondition(off["inspectAllDNS"] as? Bool == true && off["externalDNS"] as? Bool == true)
        var legacy=Profile()
        legacy.inspectAllDNS=nil
        legacy.multiVPNDNS=nil
        legacy.proxyDomains=[]
        var custom=legacy
        custom.proxyDomains=["corp.example"]
        let legacyData=try JSONEncoder().encode(Profile.Store(format:"RouteLoom/2", profiles:[legacy,custom]))
        var migrated=try Profile.Store.decode(legacyData)
        precondition(migrated[0].inspectAllDNS == true && migrated[0].proxyDomains == ["*.300.cn"])
        var split=legacy,system=legacy
        split.inspectAllDNS=false
        system.smartDNS=false
        let previous=try Profile.Store.decode(JSONEncoder().encode(Profile.Store(format:"RouteLoom/2",profiles:[split,system,smart])))
        for item in previous {
            let flags=try JSONSerialization.jsonObject(with:item.payload()) as! [String:Any]
            precondition(["smartDNS","multiVPNDNS","externalDNS","inspectAllDNS"].allSatisfy{ flags[$0] as? Bool == true })
        }
        print("Multi-VPN DNS default, restricted domains and saved preferences PASS")
        precondition(migrated[1].proxyDomains == ["corp.example"])
        migrated[0].proxyDomains=[]
        let again=try Profile.Store.decode(JSONEncoder().encode(Profile.Store(format:"RouteLoom/2",profiles:migrated)))
        precondition(again[0].proxyDomains == [])
        func sentDomains(_ p:Profile)throws->[String]? {
            let fields=try JSONSerialization.jsonObject(with:p.payload()) as! [String:Any]
            return fields["proxyDomains"] as? [String]
        }
        let cleared=try sentDomains(again[0])
        let customOnly=try sentDomains(again[1])
        precondition(cleared == ["*.300.cn"] && customOnly == ["corp.example"])
        var bypass=Profile()
        bypass.proxyDomains=try Profile.parseDomains("  , ， ")
        let blank=try sentDomains(bypass)
        precondition(blank == ["*.300.cn"] && bypass.proxyDomains == [])
        bypass.proxyBypass=false
        let disabledBlank=try sentDomains(bypass)
        bypass.proxyDomains=["corp.example"]
        let disabledCustom=try sentDomains(bypass)
        precondition(disabledBlank == nil && disabledCustom == nil)
        bypass.proxyBypass=true
        let restored=try sentDomains(bypass)
        precondition(restored == ["corp.example"])
        print("Proxy bypass default, clear, custom override and disable PASS")
        var disabled=Profile()
        disabled.smartDNS=false
        let items=[Profile(),disabled,smart]
        let old=try JSONEncoder().encode(items)
        precondition((try? Profile.Store.decode(old)) == nil)
        let store=Profile.Store(format:"RouteLoom/2",profiles:items)
        let saved=try Profile.Store.decode(JSONEncoder().encode(store))
        precondition(saved.first?.id==items.first?.id)
        precondition(saved.first?.smartDNS==nil && saved.last?.smartDNS==true)
        for profile in saved{
            let payload=try JSONSerialization.jsonObject(with:profile.payload()) as! [String:Any]
            precondition(payload["smartDNS"] as? Bool == true)
        }
        precondition(Profile.folder.lastPathComponent==AppIdentity.folder)
        let fm=FileManager.default
        let root=fm.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:root,withIntermediateDirectories:true)
        defer{try? fm.removeItem(at:root)}
        let base=root.appendingPathComponent("RouteLoom")
        let managed=base.appendingPathComponent(UUID().uuidString)
        let outside=root.appendingPathComponent("outside")
        for dir in [managed,outside,base.appendingPathComponent("Counters"),base.appendingPathComponent("Pushed"),base.appendingPathComponent("LearnedDomains")]{
            try fm.createDirectory(at:dir,withIntermediateDirectories:true)
            try Data().write(to:dir.appendingPathComponent("client.ovpn"))
        }
        for name in ["profiles.json","unrelated.txt"]{try Data().write(to:base.appendingPathComponent(name))}
        let link=base.appendingPathComponent(UUID().uuidString)
        try fm.createSymbolicLink(at:link,withDestinationURL:outside)
        func exists(_ url:URL)->Bool{fm.fileExists(atPath:url.path)}
        try Cleanup.cleanFiles(base:base,profiles:false,cache:true)
        precondition(exists(managed) && exists(base.appendingPathComponent("profiles.json")))
        for name in ["Counters","Pushed"]{precondition(!exists(base.appendingPathComponent(name)))}
        precondition(exists(base.appendingPathComponent("LearnedDomains")))
        try Cleanup.cleanFiles(base:base,profiles:true,cache:false)
        precondition(!exists(base.appendingPathComponent("LearnedDomains")))
        precondition(!exists(managed) && !exists(base.appendingPathComponent("profiles.json")))
        precondition(exists(link) && exists(outside.appendingPathComponent("client.ovpn")) && exists(base.appendingPathComponent("unrelated.txt")))
        try Cleanup.cleanFiles(base:base,profiles:true,cache:true)
        print("Selective cleanup, external files, symlinks and repeat runs PASS")
        #if TEST_KEYCHAIN
        let service=Vault.query("")[kSecAttrService as String] as! String
        precondition(service.hasPrefix("test.routeloom."))
        let a=try Vault.store("synthetic-password")
        defer{Vault.remove(a)}
        let b=try Vault.store("synthetic-otp")
        defer{Vault.remove(b)}
        try Vault.erase([a])
        let keys=try Vault.accounts()
        precondition(keys==[b])
        try Vault.erase(keys)
        let empty=try Vault.accounts()
        precondition(empty.isEmpty)
        print("Isolated Keychain selective and full cleanup PASS")
        #endif
    }
}
