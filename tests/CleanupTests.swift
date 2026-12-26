import Foundation
import Security

@main struct CleanupTests {
    static func main()throws{
        let names=try Profile.parseDomains("*.Corp.example,corp.example.，git.alt.example")
        precondition(names == ["*.corp.example","corp.example","git.alt.example"])
        for invalid in ["*","*.com","bad..example","https://corp.example","192.168.0.1"]{
            precondition((try? Profile.parseDomains(invalid)) == nil)
        }
        var smart=Profile()
        smart.smartDNS=true
        let fields=try JSONSerialization.jsonObject(with:smart.payload()) as! [String:Any]
        precondition(fields["smartDNS"] as? Bool == true)
        var disabled=Profile()
        disabled.smartDNS=false
        let items=[Profile(),disabled,smart]
        let old=try JSONEncoder().encode(items)
        precondition((try? Profile.Store.decode(old)) == nil)
        let store=Profile.Store(format:"RouteLoom/2",profiles:items)
        let saved=try Profile.Store.decode(JSONEncoder().encode(store))
        precondition(saved.first?.id==items.first?.id)
        precondition(saved.first?.smartDNS==nil && saved.last?.smartDNS==true)
        for (profile,expected) in zip(saved,[true,false,true]){
            let payload=try JSONSerialization.jsonObject(with:profile.payload()) as! [String:Any]
            precondition(profile.smartDNSEnabled==expected && payload["smartDNS"] as? Bool == expected)
        }
        precondition(Profile.folder.lastPathComponent=="RouteLoom")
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
