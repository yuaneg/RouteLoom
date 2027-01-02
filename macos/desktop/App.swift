import SwiftUI
import Combine
import AppKit

@MainActor final class VPN: ObservableObject {
    @Published var deleting=Set<Int>()
    @Published var profiles=[Profile]()
    @Published var draft:Draft?
    @Published var failure=""
    @Published var lines = [LineRuntime]()
    var indices:[Int]{profiles.indices.filter{!profiles[$0].id.isEmpty}}
    var helperHelp: (() -> Void)?
    private var wakeObserver:AnyCancellable?
    init(){
        signal(SIGPIPE,SIG_IGN)
        wakeObserver=NSWorkspace.shared.notificationCenter.publisher(for:NSWorkspace.didWakeNotification)
            .receive(on:RunLoop.main).sink{[weak self] _ in
                guard let self else{return}
                for i in self.indices where self.lines[i].desired && self.lines[i].state != "正在断开" {
                    try? self.lines[i].pipe?.fileHandleForWriting.write(contentsOf:Data("wake\n".utf8))
                }
            }
        do{for p in try Profile.load(){append(p)}}catch{failure="无法读取配置列表，请检查 profiles.json"}
    }
    func append(_ p:Profile){
        profiles.append(p);lines.append(LineRuntime())
    }
    func edit(_ i:Int?=nil){
        guard failure.isEmpty else{return}
        if let i,lines[i].desired || lines[i].job != nil{
            let alert=NSAlert()
            alert.alertStyle = .informational
            alert.messageText="请先断开连接"
            alert.informativeText="请关闭「\(profiles[i].name)」右侧的开关，待线路断开后再编辑。"
            alert.addButton(withTitle:"知道了")
            alert.runModal()
            return
        }
        draft=Draft(i.map{profiles[$0]} ?? Profile(),i)
    }
    func save(_ d:Draft,connect:Bool=false)throws{
        var p=d.value
        p.dnsOnlyDomains=try Profile.parseDNSDomains(d.dnsDomains)
        p.healthTarget=try Profile.parseHealthTarget(p.healthTarget)
        if p.proxyBypass != false { p.proxyDomains=try Profile.parseDomains(d.domains) }
        let old=d.index.map{profiles[$0]}
        p.name=p.name.trimmingCharacters(in:.whitespacesAndNewlines)
        p.username=p.username.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !p.name.isEmpty,p.name.count<=50 else{throw Failure("请输入线路名称（最多 50 个字符）")}
        guard !indices.contains(where:{$0 != d.index && profiles[$0].name==p.name}) else{throw Failure("线路名称已存在")}
        let changed=old?.path != p.path
        if changed && p.username.isEmpty && d.secret.isEmpty && !p.dynamic{
            p.certOnly = try !Importer.requiresAccount(p.path)
        }
        let cert=p.certOnly==true
        let replace=old?.certOnly != p.certOnly || changed || old?.dynamic != p.dynamic || old?.username != p.username || !d.secret.isEmpty || (!cert && p.credential==nil)
        if replace && !cert{
            guard !p.username.isEmpty,!d.secret.isEmpty,!p.username.contains(where:{$0.isNewline}),!d.secret.contains(where:{$0.isNewline}),p.username.utf8.count<=512,d.secret.utf8.count<=512 else{throw Failure("请填写用户名和密码或 TOTP 密钥")}
            if p.dynamic {
                d.secret=d.secret.replacingOccurrences(of:" ",with:"").uppercased()
                guard d.secret.range(of:"^[A-Z2-7]{8,}=*$",options:.regularExpression) != nil else{throw Failure("请输入有效的 Base32 密钥")}
            }
        }
        for item in [d.keyPassword,d.prefix] {
            guard item.utf8.count<=240,!item.contains(where:{$0.isNewline}) else{throw Failure("附加凭据格式错误")}
        }
        var copied:URL?,newKey:String?,privateKey:String?,prefixKey:String?
        do{
            if changed {let file=try Importer.copy(p.path,into:Profile.folder);copied=file;p.path=file.path}
            if replace{
                if !cert{newKey=try Vault.store(d.secret)};p.credential=newKey
            }
            if changed || !d.keyPassword.isEmpty {
                if !d.keyPassword.isEmpty{privateKey=try Vault.store(d.keyPassword)}
                p.keyCredential=privateKey
            }
            if changed || !p.dynamic || !d.prefix.isEmpty || old?.username != p.username {
                if p.dynamic && !d.prefix.isEmpty{prefixKey=try Vault.store(d.prefix)}
                p.prefixCredential=prefixKey
            }
            var next=profiles
            if let i=d.index{next[i]=p}else{next.append(p)}
            try Profile.save(next.filter{!$0.id.isEmpty})
        }catch{
            if let copied{Importer.clean(copied.path,base:Profile.folder)}
            Vault.remove(newKey);Vault.remove(privateKey);Vault.remove(prefixKey);throw error
        }
        if let i=d.index{profiles[i]=p;lines[i].details="";lines[i].state="未连接"}else{append(p)}
        if let old { retireKeys(old, keeping:indices.map { profiles[$0] }) }
        if changed,let old{
            Importer.clean(old.path,base:Profile.folder)
            if old.id.range(of:"^[A-Za-z0-9-]{1,64}$",options:.regularExpression) != nil {
                try? FileManager.default.removeItem(at:Profile.folder.appendingPathComponent("Pushed").appendingPathComponent(old.id))
            }
        }
        draft=nil
        if connect{toggle(d.index ?? (profiles.count-1))}
    }
    private func retireKeys(_ old:Profile, keeping:[Profile]){
        do { try Vault.retire(old.savedKeys,keeping:keeping) }
        catch {
            let alert=NSAlert()
            alert.messageText="线路列表已更新，旧凭据清理未完成"
            alert.informativeText="可在设置 → 凭据管理中重试。"
            alert.runModal()
        }
    }
    func remove(_ i:Int){
        guard indices.contains(i),!deleting.contains(i) else{return}
        let active=lines[i].desired || lines[i].job != nil
        let alert=NSAlert()
        alert.alertStyle = .warning
        alert.messageText="删除「"+profiles[i].name+"」？"
        let scope="将清理应用保存的凭据和导入副本。"
        alert.informativeText=(active ? "将先断开这条线路并停止自动重连。":"")+scope+"原始配置文件和其他线路不会被删除。"
        alert.addButton(withTitle:"取消").keyEquivalent="\r"
        let confirm=alert.addButton(withTitle:active ? "断开并删除":"删除")
        confirm.hasDestructiveAction=true
        guard alert.runModal() == .alertSecondButtonReturn else{return}
        deleting.insert(i)
        lines[i].desired=false
        if lines[i].job != nil {
            lines[i].state="正在断开"
            lines[i].pipe?.fileHandleForWriting.closeFile()
        }else{finishRemoval(i)}
    }
    private func finishRemoval(_ i:Int){
        guard deleting.remove(i) != nil,lines[i].job==nil else{return}
        let removed=profiles[i]
        let remaining=indices.filter{$0 != i}.map{profiles[$0]}
        do{
            try Profile.save(remaining)
        }catch{
            let alert=NSAlert(error:error)
            alert.messageText="无法保存线路列表，已保留线路"
            alert.runModal()
            return
        }
        retireKeys(removed, keeping:remaining)
        if !remaining.contains(where:{$0.path==removed.path}){Importer.clean(removed.path,base:Profile.folder)}
        if removed.id.range(of:"^[A-Za-z0-9-]{1,64}$",options:.regularExpression) != nil{
            try? FileManager.default.removeItem(at:Profile.folder.appendingPathComponent("Counters").appendingPathComponent(removed.id))
            try? FileManager.default.removeItem(at:Profile.folder.appendingPathComponent("LearnedDomains").appendingPathComponent(removed.id+".json"))
            try? FileManager.default.removeItem(at:Profile.folder.appendingPathComponent("Pushed").appendingPathComponent(removed.id))
        }
        // Keep the other process callbacks at their original array indices.
        profiles[i].id=""
        if draft?.index==i{draft=nil}
    }
    func toggle(_ i:Int) {
        guard indices.contains(i),lines[i].state != "正在断开",draft?.index != i else{return}
        lines[i].desired.toggle()
        if !lines[i].desired && lines[i].job==nil {lines[i].state="未连接";lines[i].details="";return}
        launch(i)
    }
    var count:Int { indices.filter{lines[$0].state=="已连接"}.count }
    func launch(_ i:Int) {
        if lines[i].job != nil {
            lines[i].state="正在断开"
            lines[i].pipe?.fileHandleForWriting.closeFile()
            return
        }
        lines[i].network=nil
        let p=Process(), output=Pipe(), input=Pipe()
        p.executableURL=Bundle.main.url(forAuxiliaryExecutable:AppIdentity.client)
        p.arguments=["--profile","--desktop","--events"]
        p.standardInput=input
        p.standardOutput=output
        p.standardError=FileHandle.nullDevice
        lines[i].job=p
        lines[i].pipe=input
        lines[i].state="正在连接"
        lines[i].details=""
        do {
            let payload=try profiles[i].payload()
            try p.run()
            try input.fileHandleForWriting.write(contentsOf:payload)
        } catch {
            lines[i].desired=false;lines[i].job=nil; lines[i].pipe=nil; lines[i].state="启动失败"; lines[i].details=error.localizedDescription;return
        }
        DispatchQueue.global().async {
            var pending=Data()
            while true {
                let chunk=output.fileHandleForReading.availableData
                if chunk.isEmpty {break}
                pending.append(chunk)
                while let end=pending.firstIndex(of:10) {
                    let event=try? JSONDecoder().decode(EngineEvent.self,from:Data(pending[..<end]))
                    pending.removeSubrange(...end)
                    guard let event else{continue}
                    DispatchQueue.main.async {
                        guard self.lines.indices.contains(i),self.lines[i].job === p,self.lines[i].state != "正在断开" else{return}
                        self.lines[i].receive(event)
                        if event.kind == .challenge {
                            let prompt=NSAlert()
                            prompt.messageText=self.profiles[i].name+" · 二次验证"
                            prompt.informativeText="请输入本次登录的验证码。验证码不会保存。"
                            let field=NSSecureTextField(frame:NSRect(x:0,y:0,width:250,height:28))
                            prompt.accessoryView=field
                            prompt.window.initialFirstResponder=field
                            prompt.addButton(withTitle:"验证")
                            prompt.addButton(withTitle:"取消")
                            let ok=prompt.runModal() == .alertFirstButtonReturn
                            guard self.lines.indices.contains(i),self.lines[i].job === p,self.lines[i].desired else{return}
                            let reply=field.stringValue
                            if !ok || reply.isEmpty || reply.contains(where:{$0.isNewline}) {self.toggle(i);return}
                            try? input.fileHandleForWriting.write(contentsOf:Data("answer \(reply)\n".utf8))
                        }
                    }
                }
            }
            p.waitUntilExit()
            DispatchQueue.main.async {
                guard self.lines.indices.contains(i), self.lines[i].job === p else { return }
                self.lines[i].network=nil
                let stopped=self.lines[i].state=="正在断开"
                self.lines[i].job=nil;self.lines[i].pipe=nil;self.lines[i].since=nil
                self.lines[i].state=stopped ? "未连接":"连接中断"
                if self.deleting.contains(i){self.finishRemoval(i);return}
                self.lines[i].desired=false
                if stopped {self.lines[i].details=""}
                else if self.lines[i].details.isEmpty || self.lines[i].details.hasPrefix("utun") || self.lines[i].details.hasPrefix("无匹配路由") {self.lines[i].details="连接已停止，请检查配置或重新连接"}
            }
        }
    }
    func all(_ connect:Bool) {
        for i in indices where lines[i].desired != connect && lines[i].state != "正在断开" {toggle(i)}
    }
}
extension VPN {
    func tint(_ i:Int)->NSColor {
        if lines[i].state=="已连接" { return .systemGreen }
        if lines[i].state=="检测中" { return .systemYellow }
        if lines[i].state=="等待重连" { return .systemBlue }
        return lines[i].desired ? .systemOrange : .systemGray
    }
}
struct LineCard:View{
    @ObservedObject var vpn:VPN
    let i:Int
    var body:some View{
        let p=vpn.profiles[i]
        let active=vpn.lines[i].desired || vpn.lines[i].job != nil
        let color=Color(nsColor:vpn.tint(i))
        let compact=vpn.lines[i].details.hasPrefix("utun") && vpn.lines[i].details.count <= 24 && vpn.lines[i].since != nil
        VStack(alignment:.leading,spacing:13){
            HStack(spacing:12){
                Image(systemName:p.dynamic ? "shield.lefthalf.filled":"lock.shield.fill")
                    .font(.system(size:23,weight:.medium))
                    .foregroundStyle(p.dynamic ? Color.teal:Color.blue)
                    .frame(width:46,height:46)
                    .background((p.dynamic ? Color.teal:Color.blue).opacity(0.10),in:RoundedRectangle(cornerRadius:14))
                VStack(alignment:.leading,spacing:5){
                    Text(p.name).font(.system(size:16,weight:.semibold)).lineLimit(1).help(p.name)
                    Label(p.certOnly==true ? "客户端证书":p.dynamic ? "动态验证码 · TOTP":"静态密码",systemImage:p.certOnly==true ? "checkmark.seal":p.dynamic ? "timer":"key").foregroundStyle(.secondary).font(.callout)
                }
                Spacer()
                Button {vpn.edit(i)} label:{
                    Image(systemName:"pencil")
                        .font(.system(size:14,weight:.semibold))
                        .foregroundStyle(Color.accentColor)
                        .frame(width:30,height:30)
                        .background(Color.accentColor.opacity(0.1),in:Circle())
                        .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .help(active ? "请先断开线路再编辑" : "编辑线路")
                .accessibilityLabel("编辑线路 " + p.name)
                Toggle(p.name,isOn:Binding(get:{vpn.lines[i].desired},set:{_ in vpn.toggle(i)})).toggleStyle(.switch).labelsHidden().tint(color)
            }.disabled(vpn.lines[i].state=="正在断开")
            Divider()
            HStack(spacing:7){
                Circle().fill(color).frame(width:8,height:8).padding(3).background(color.opacity(0.13),in:Circle())
                Text(vpn.lines[i].state).font(.callout.weight(.medium))
                Spacer()
                if vpn.lines[i].needsHelperHelp {
                    Button("授权失败怎么办？"){ vpn.helperHelp?() }.buttonStyle(.link)
                }
                if compact {
                    Text(vpn.lines[i].details).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                    Divider().frame(height:12).padding(.horizontal,3)
                }
                if let date=vpn.lines[i].since{
                    Image(systemName:"clock").foregroundStyle(.secondary)
                    Text(date,style:.timer).monospacedDigit().foregroundStyle(.secondary).fixedSize()
                }
            }
            if !vpn.lines[i].details.isEmpty && !compact {Text(vpn.lines[i].details).font(.caption).foregroundStyle(.secondary).lineLimit(3).textSelection(.enabled)}
        }.padding(.horizontal,18).padding(.vertical,17)
         .background(.background,in:RoundedRectangle(cornerRadius:17))
         .shadow(color:.black.opacity(0.035),radius:4,y:2)
         .overlay(RoundedRectangle(cornerRadius:17).strokeBorder(.primary.opacity(0.065)))
    }
}
struct Panel:View{
    @ObservedObject var vpn:VPN
    var body:some View{
        Group{
            if let draft=vpn.draft{Editor(vpn:vpn,draft:draft)}
            else{
                VStack(spacing:0){
                    HStack(spacing:10){
                        Image(nsImage:NSApp.applicationIconImage).resizable().frame(width:56,height:56)
                        VStack(alignment:.leading,spacing:4){
                            Text(AppIdentity.name).lineLimit(1).minimumScaleFactor(0.65).font(.system(size:23,weight:.bold,design:.rounded))
                            Text(vpn.indices.isEmpty ? "OpenVPN" : "已连接 \(vpn.count) / \(vpn.indices.count) 条线路")
                                .font(.callout).foregroundStyle(.secondary).monospacedDigit()
                        }
                        Spacer()
                        if !vpn.indices.isEmpty{
                            let on=vpn.indices.allSatisfy{vpn.lines[$0].desired}
                            Button{vpn.all(!on)}label:{
                                Label(on ? "全部断开":"全部连接",systemImage:on ? "power":"bolt.fill")
                            }.controlSize(.large).connectionButtonShape()
                        }
                    }.padding(.horizontal,22).padding(.bottom,18)
                    if !vpn.failure.isEmpty{Text(vpn.failure).foregroundStyle(.red)}
                    if vpn.indices.isEmpty{
                        Spacer()
                        VStack(spacing:14){
                            Image(systemName:"network").font(.system(size:38)).foregroundStyle(.blue)
                            Text("导入 OpenVPN 配置，添加第一条线路").foregroundStyle(.secondary)
                            Button{vpn.edit()}label:{Label("导入线路",systemImage:"plus")}
                                .buttonStyle(.borderedProminent).controlSize(.large)
                        }.disabled(!vpn.failure.isEmpty)
                        Spacer()
                    }else{
                        HStack{
                            Text("我的线路").font(.headline)
                            Spacer()
                            Button{vpn.edit()}label:{
                                Label("导入线路",systemImage:"plus").font(.callout.weight(.semibold))
                                    .padding(.horizontal,12).padding(.vertical,6)
                                    .foregroundStyle(Color.accentColor)
                                    .background(Color.accentColor.opacity(0.09),in:Capsule())
                            }.buttonStyle(.plain)
                        }.padding(.horizontal,24).padding(.bottom,6)
                        ScrollView{
                            VStack(spacing:14){
                                ForEach(vpn.indices,id:\.self){i in LineCard(vpn:vpn,i:i)}
                            }.padding(.horizontal,22).padding(.top,6).padding(.bottom,18)
                        }.bounceWhenScrollable()
                    }
                }.padding(.top,13)
                .background(LinearGradient(colors:[Color.accentColor.opacity(0.065),.clear],startPoint:.topLeading,endPoint:.center)
                    .background(Color(nsColor:.windowBackgroundColor)).ignoresSafeArea())
            }
        }.frame(width:500,height:vpn.draft != nil || vpn.indices.count > 2 ? 500 : (vpn.indices.count == 2 ? 415 : 320))
    }
}
@MainActor final class Delegate:NSObject,NSApplicationDelegate, NSMenuDelegate {
    let vpn=VPN()
    private var observer:AnyCancellable?
    private var item:NSStatusItem!
    var panel:NSWindow!
    var cleaning=false
    static func menuIcon(connected:Bool)->NSImage? {
        guard let symbol=NSImage(systemSymbolName:"point.3.connected.trianglepath.dotted",accessibilityDescription:AppIdentity.name) else{return nil}
        guard connected else{return symbol}
        let green=symbol.withSymbolConfiguration(.init(paletteColors:[.systemGreen]))
        green?.isTemplate=false
        return green ?? symbol
    }
    func applicationDidFinishLaunching(_ notification:Notification){
        vpn.helperHelp = { [weak self] in self?.showSetupFailure(restore:false) }
        let main=NSMenu()
        let edit=NSMenu(title:"编辑")
        let root=main.addItem(withTitle:"编辑",action:nil,keyEquivalent:"")
        root.submenu=edit
        for (title,action,shortcut) in [("撤销","undo:","z"),("剪切","cut:","x"),("复制","copy:","c"),("粘贴","paste:","v"),("全选","selectAll:","a")] {
            edit.addItem(withTitle:title,action:NSSelectorFromString(action),keyEquivalent:shortcut)
        }
        NSApp.mainMenu=main
        let key="NSStatusItem Preferred Position RouteLoom"
        if UserDefaults.standard.object(forKey:key)==nil {UserDefaults.standard.set(300,forKey:key)}
        item=NSStatusBar.system.statusItem(withLength:24)
        item.autosaveName="RouteLoom"
        item.isVisible=true
        item.button?.image=Self.menuIcon(connected:false)
        if item.button?.image == nil {item.button?.title="V"}
        item.button?.toolTip=AppIdentity.name
        let menu=NSMenu()
        menu.delegate=self
        item.menu=menu
        menuNeedsUpdate(menu)
        observer=vpn.$lines.receive(on:RunLoop.main).sink{[weak self] _ in
            guard let self else{return}
            self.item.button?.image=Self.menuIcon(connected:self.vpn.count>0)
            self.item.button?.toolTip="\(AppIdentity.name) · 已连接 \(self.vpn.count) / \(self.vpn.indices.count)"
            for entry in menu.items where entry.action == #selector(Delegate.change(_:)) && self.vpn.indices.contains(entry.tag){
                self.updateLine(entry,entry.tag)
            }
        }
        let host=NSHostingController(rootView:Panel(vpn:vpn))
        host.sizingOptions=[.minSize,.maxSize,.preferredContentSize]
        panel=NSWindow(contentViewController:host)
        panel.title=AppIdentity.name
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent=true
        panel.styleMask=[.titled,.closable,.fullSizeContentView]
        panel.isReleasedWhenClosed=false
        panel.setContentSize(panel.contentView!.fittingSize)
        panel.center()
        showPanel()
        // Run setup before starting any restored lines or consuming a TOTP.
        DispatchQueue.main.async { [weak self] in if !UserDefaults.standard.bool(forKey:"helperRemoved"){self?.prepareHelper(restore:true)} }
    }
    var installing:Process?
    func prepareHelper(restore:Bool=false,repair:Bool=false) {
        guard installing == nil else{return}
        guard let binary=Bundle.main.url(forAuxiliaryExecutable:AppIdentity.client) else{
            let alert=NSAlert()
            alert.messageText="应用包缺少网络助手安装程序"
            alert.informativeText="请将完整的应用复制到「应用程序」后再打开。"
            alert.runModal()
            return
        }
        let process=Process()
        process.executableURL=binary
        process.arguments=[repair ? "--repair-helper" : "--install-helper"]
        let errors=Pipe()
        process.standardError=errors
        installing=process
        do{try process.run()}catch{installing=nil;showSetupFailure(restore:restore,reason:error.localizedDescription);return}
        DispatchQueue.global(qos:.userInitiated).async { [weak self] in
            let data=errors.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            let reason=String(decoding:data,as:UTF8.self).trimmingCharacters(in:.whitespacesAndNewlines)
            DispatchQueue.main.async {
                guard let self else{return}
                self.installing=nil
                guard process.terminationStatus==0 else{
                    self.showSetupFailure(restore:restore,reason:reason)
                    return
                }
                UserDefaults.standard.removeObject(forKey:"helperRemoved")
                if repair {
                    self.showPanel()
                    let alert=NSAlert()
                    alert.messageText="网络助手已就绪"
                    alert.informativeText="已验证当前用户的授权和助手响应。"
                    alert.runModal()
                }
                if restore && CommandLine.arguments.contains("--restore"){
                    for i in self.vpn.indices where !self.vpn.lines[i].desired && CommandLine.arguments.contains(self.vpn.profiles[i].id){
                        self.vpn.toggle(i)
                    }
                }
            }
        }
    }
    private func showSetupFailure(restore:Bool,reason:String=""){
        let alert=NSAlert()
        alert.alertStyle = .warning
        alert.messageText="网络助手尚未就绪"
        alert.informativeText="""
        1. 请将完整的应用拖到「应用程序」，从那里打开。
        2. 点击「重新授权」，在 macOS 弹窗中使用管理员账号确认。修复会重启共享助手，可能中断其他线路，保留配置和钥匙串。
        3. 如果没有弹窗或仍然失败，请查看「手动修复指引」。
        """
        if !reason.isEmpty {
            alert.informativeText += "\n\n失败详情：" + String(reason.prefix(400))
        }
        alert.addButton(withTitle:"稍后")
        alert.addButton(withTitle:"重新授权")
        alert.addButton(withTitle:"手动修复指引")
        switch alert.runModal() {
        case .alertSecondButtonReturn: prepareHelper(restore:restore,repair:true)
        case .alertThirdButtonReturn: showHelperGuide()
        default: break
        }
    }
    func showHelperGuide(){
        let alert=NSAlert()
        alert.messageText="手动修复网络助手"
        alert.informativeText="请先断开 VPN。打开「应用程序 → 实用工具 → 终端」，按下方说明逐行操作。输入管理员密码时终端不会显示字符。公司管理的 Mac 请联系管理员。"
        let scroll=NSScrollView(frame:NSRect(x:0,y:0,width:510,height:300))
        scroll.hasVerticalScroller=true
        scroll.borderType = .bezelBorder
        let text=NSTextView(frame:NSRect(origin:.zero,size:scroll.contentSize))
        text.isEditable=false
        text.isSelectable=true
        text.isVerticallyResizable=true
        text.autoresizingMask = [.width]
        text.textContainerInset=NSSize(width:8,height:8)
        text.font = .monospacedSystemFont(ofSize:12,weight:.regular)
        text.string=Cleanup.helperGuide
        text.sizeToFit()
        scroll.documentView=text
        alert.accessoryView=scroll
        alert.addButton(withTitle:"完成")
        alert.addButton(withTitle:"仅复制检查命令")
        if alert.runModal() == .alertSecondButtonReturn {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(Cleanup.helperChecks, forType:.string)
        }
    }
    func updateLine(_ entry:NSMenuItem,_ i:Int){
        let state=vpn.lines[i].state
        entry.title="\(vpn.profiles[i].name)   ·   \(state)"
        let color=vpn.tint(i)
        let image=NSImage(size:NSSize(width:16,height:16),flipped:false){_ in
            color.setFill()
            NSBezierPath(ovalIn:NSRect(x:3,y:3,width:10,height:10)).fill()
            return true
        }
        image.isTemplate=false
        entry.image=image
        entry.isEnabled=state != "正在断开" && vpn.draft?.index != i
    }
    func menuNeedsUpdate(_ menu:NSMenu){
        menu.autoenablesItems=false
        menu.removeAllItems()
        if cleaning {menu.addItem(withTitle:"正在清理…",action:nil,keyEquivalent:"").isEnabled=false;return}
        @discardableResult func add(_ title:String,_ icon:String,_ action:Selector)->NSMenuItem {
            let entry=menu.addItem(withTitle:title,action:action,keyEquivalent:"")
            entry.target=self
            if !icon.isEmpty{
                entry.image=NSImage(systemSymbolName:icon,accessibilityDescription:nil)
                entry.image?.size=NSSize(width:16,height:16)
            }
            return entry
        }
        menu.minimumWidth=240
        if !vpn.indices.isEmpty{
            if #available(macOS 14, *) {
                menu.addItem(.sectionHeader(title:"我的线路"))
            } else {
                menu.addItem(NSMenuItem(title:"我的线路", action:nil, keyEquivalent:""))
            }
            for i in vpn.indices {
                let entry=add("","",#selector(change(_:)))
                entry.tag=i
                updateLine(entry,i)
            }
            menu.addItem(.separator())
            add("全部连接","bolt.fill",#selector(connect)).isEnabled=vpn.indices.contains{!vpn.lines[$0].desired}
            add("全部断开","power",#selector(disconnect)).isEnabled=vpn.indices.contains{vpn.lines[$0].desired}
        }
        if !vpn.indices.isEmpty {menu.addItem(.separator())}
        add("打开 \(AppIdentity.name)","macwindow",#selector(showPanel))
        add(diagnosing ? "正在诊断…" : "网络诊断…","network",#selector(diagnose)).isEnabled = !diagnosing
        add("导入线路…","plus.circle",#selector(importProfile)).isEnabled=vpn.draft==nil
        let settings=add("设置","gearshape",#selector(credentials))
        add(checkingRelease ? "正在检查更新…" : "检查更新…","arrow.triangle.2.circlepath",#selector(checkRelease)).isEnabled = !checkingRelease
        settings.submenu=settingsMenu()
        settings.isEnabled=vpn.draft==nil && !cleaning && installing==nil
        menu.addItem(.separator())
        add("退出 \(AppIdentity.name)","rectangle.portrait.and.arrow.right",#selector(quit)).keyEquivalent="q"
    }
    var diagnosing = false
    private var checkingRelease = false
    @objc func checkRelease() {
        guard !checkingRelease else { return }
        checkingRelease = true
        Task { @MainActor in
            defer { checkingRelease = false }
            let current = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "未知"
            let alert = NSAlert()
            var page = Updates.latest
            do {
                let (tag, newer, url) = try await Updates.check(current: current)
                page = url
                alert.messageText = newer ? "发现新版本 v\(tag)" : "暂无新版本"
                alert.informativeText = "当前版本 v\(current) · GitHub 最新正式版 v\(tag)"
            } catch {
                alert.messageText = "暂时无法检查更新"
                alert.informativeText = "当前版本 v\(current)。请检查网络，或直接查看 GitHub 发布页。"
            }
            alert.addButton(withTitle: "查看发布页")
            alert.addButton(withTitle: "关闭")
            NSApp.activate(ignoringOtherApps: true)
            if alert.runModal() == .alertFirstButtonReturn { NSWorkspace.shared.open(page) }
        }
    }
    @objc func change(_ sender:NSMenuItem){
        if vpn.lines[sender.tag].state != "正在断开" { vpn.toggle(sender.tag) }
    }
    @objc func importProfile(){showPanel();if vpn.draft==nil{vpn.edit()}}
    @objc func connect(){vpn.all(true)}
    @objc func disconnect(){vpn.all(false)}
    @objc func quit(){vpn.all(false);NSApp.terminate(nil)}
    @objc func showPanel(){
        guard !cleaning else{return}
        NSApp.activate(ignoringOtherApps:true)
        panel.makeKeyAndOrderFront(nil)
    }
    func applicationShouldHandleReopen(_ sender:NSApplication,hasVisibleWindows flag:Bool)->Bool{
        showPanel()
        return true
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication)->Bool{false}
}
@main struct Desktop {
    @MainActor static func main(){
        let app=NSApplication.shared
        let delegate=Delegate()
        app.setActivationPolicy(.accessory)
        app.delegate=delegate
        withExtendedLifetime(delegate){app.run()}
    }
}

extension View {
    @ViewBuilder
    func connectionButtonShape() -> some View {
        if #available(macOS 14, *) {
            self.buttonBorderShape(.capsule)
        } else {
            self
        }
    }

    @ViewBuilder
    func bounceWhenScrollable() -> some View {
        if #available(macOS 13.3, *) {
            self.scrollBounceBehavior(.basedOnSize)
        } else {
            self
        }
    }
}
