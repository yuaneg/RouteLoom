import AppKit

extension Delegate {
    func settingsMenu()->NSMenu {
        let menu=NSMenu(title:"设置")
        let dns=menu.addItem(withTitle:"匹配虚拟网卡 DNS（含 Mihomo）",action:#selector(toggleMihomoDNS),keyEquivalent:"")
        dns.target=self
        dns.state=Profile.preferMihomoDNS ? .on : .off
        dns.toolTip="多 VPN 智能解析同时查询主网络和可用的虚拟网卡 DNS，按路由选择答案。更改后重新连接所有线路生效。"
        menu.addItem(.separator())
        for (title,icon,action) in [
            ("凭据管理","key",#selector(credentials)),
            ("网络助手管理","shield.lefthalf.filled",#selector(networkSettings)),
            ("卸载 \(AppIdentity.name)…","trash",#selector(uninstallApp))] {
            if icon=="trash"{menu.addItem(.separator())}
            let entry=menu.addItem(withTitle:title,action:action,keyEquivalent:"")
            entry.image=NSImage(systemSymbolName:icon,accessibilityDescription:nil)
            entry.target=self
        }
        return menu
    }

    @objc func toggleMihomoDNS(){
        Profile.preferMihomoDNS.toggle()
        if vpn.indices.contains(where:{vpn.lines[$0].desired && vpn.profiles[$0].multiVPNEnabled}) {
            message("重新连接后生效","请在方便时断开并重新连接所有开启了多 VPN 智能解析的线路。当前连接会保持原设置。")
        }
    }

    private func message(_ title:String,_ text:String){
        let a=NSAlert()
        a.messageText=title
        a.informativeText=text
        a.runModal()
    }

    private func confirm(_ title:String,_ text:String,_ action:String)->Bool {
        let a=NSAlert()
        a.alertStyle = .warning
        a.messageText=title
        a.informativeText=text
        a.addButton(withTitle:"取消").keyEquivalent="\r"
        a.addButton(withTitle:action).hasDestructiveAction=true
        return a.runModal() == .alertSecondButtonReturn
    }

    @objc func credentials(){
        showPanel()
        let indices=vpn.indices
        if vpn.failure.isEmpty && !Vault.pending.isEmpty &&
            confirm("重试清理旧凭据？","仅重试先前未完成的删除，保留当前线路仍引用的凭据。","重试清理") {
            do {
                try Vault.retire(Vault.pending,keeping:indices.map{vpn.profiles[$0]})
                Vault.pending=[]
            } catch { message("清理未完成",error.localizedDescription) }
        }
        let a=NSAlert()
        a.messageText="凭据管理"
        a.informativeText="仅显示凭据类型，不读取密码。编辑或清除前请先断开对应线路。外部文件和证书副本不会被清除。"
        let picker=NSPopUpButton(frame:NSRect(x:0,y:0,width:350,height:28))
        for i in indices {
            let profile=vpn.profiles[i]
            picker.addItem(withTitle:profile.name+"  ·  "+profile.storageSummary)
        }
        if !indices.isEmpty{a.accessoryView=picker}
        else{a.informativeText="还没有线路。可打开“钥匙串访问”，搜索 \(AppIdentity.bundleId) 查看遗留条目。"}
        a.addButton(withTitle:"完成")
        a.addButton(withTitle:"编辑").isEnabled = !indices.isEmpty
        a.addButton(withTitle:"清除凭据…").isEnabled = !indices.isEmpty
        a.addButton(withTitle:"钥匙串访问")
        let result=a.runModal()
        if result.rawValue==1003 {
            if let url=NSWorkspace.shared.urlForApplication(withBundleIdentifier:"com.apple.keychainaccess"){
                NSWorkspace.shared.open(url)
            }else{message("钥匙串访问","请通过 Spotlight 搜索“钥匙串访问”，再搜索 \(AppIdentity.bundleId)。")}
            return
        }
        guard result == .alertSecondButtonReturn || result == .alertThirdButtonReturn,
              indices.indices.contains(picker.indexOfSelectedItem) else{return}
        let i=indices[picker.indexOfSelectedItem]
        guard vpn.indices.contains(i),vpn.lines[i].job==nil,!vpn.lines[i].desired else{
            message("线路仍在运行","请先断开这条线路。");return
        }
        if result == .alertSecondButtonReturn {vpn.edit(i);return}
        var p=vpn.profiles[i]
        guard !p.savedKeys.isEmpty else{message("没有已保存的钥匙串凭据","外部账号文件、TOTP 文件和证书不在清除范围内。");return}
        guard confirm("清除「"+p.name+"」的凭据？","将删除此线路独用的钥匙串密码和密钥。请先备份 TOTP 密钥，清除后需要重新填写。","清除凭据") else{return}
        do{
            let old=p.savedKeys
            p.credential=nil;p.keyCredential=nil;p.prefixCredential=nil
            var list=vpn.profiles
            list[i]=p
            try Profile.save(list.filter{!$0.id.isEmpty})
            vpn.profiles[i]=p
            vpn.lines[i].details="凭据引用已移除，若清理失败请在凭据管理中重试"
            try Vault.retire(old,keeping:vpn.indices.map{vpn.profiles[$0]})
            vpn.lines[i].details="凭据已清除，请在编辑中重新填写"
        }catch{message("清理未完成",error.localizedDescription)}
    }

    @objc func networkSettings(){
        showPanel()
        let a=NSAlert()
        a.messageText="网络助手管理"
        let installed=Cleanup.helperExists
        a.informativeText=(installed ? (Cleanup.enrolled ? "当前用户已有授权记录。":"检测到助手文件，当前用户尚无新版授权记录。"):"未安装网络助手。")+"\n移除会撤销本机所有用户的助手授权，保留线路和钥匙串。下次连接时需重新授权。"
        a.addButton(withTitle:"完成")
        a.addButton(withTitle:installed ? "检查并更新":"安装助手")
        if installed{a.addButton(withTitle:"移除助手…")}
        switch a.runModal(){
        case .alertSecondButtonReturn:prepareHelper()
        case .alertThirdButtonReturn:
            guard confirm("移除网络助手和全部授权？","将断开本应用所有线路并停用本机共享助手。此操作需要管理员确认。","断开并移除") else{return}
            afterDisconnect {
                try Cleanup.removeHelper()
                UserDefaults.standard.set(true,forKey:"helperRemoved")
                self.message("网络助手已移除","已清理授权记录，线路和凭据仍保留。")
            }
        default:break
        }
    }

    private func afterDisconnect(_ action:@escaping @MainActor () throws->Void){
        guard !cleaning,installing==nil,vpn.draft==nil else{return}
        cleaning=true
        panel.orderOut(nil)
        vpn.all(false)
        Task { @MainActor in
            defer {cleaning=false}
            for _ in 0..<150 {
                if vpn.lines.allSatisfy({$0.job==nil}){break}
                try? await Task.sleep(nanoseconds:100_000_000)
            }
            do {
                guard vpn.lines.allSatisfy({$0.job==nil}) else{throw Failure("仍有线路未停止，未执行清理，请稍后重试。")}
                try action()
            }catch{
                message("操作未完成","已执行的清理不会回滚。\n"+error.localizedDescription)
            }
        }
    }

    @objc func uninstallApp(){
        showPanel()
        let a=NSAlert()
        a.messageText="卸载 \(AppIdentity.name)"
        a.informativeText="请选择要同时清理的内容。应用将移到废纸篓。用户数据清理仅限当前账号，外部原件不会删除。"
        let choices=["线路配置、证书和私钥副本","钥匙串中的所有 \(AppIdentity.name) 密码与密钥","路由缓存、TOTP 周期记录和偏好设置","网络助手和授权记录（本机所有用户）"]
        let stack=NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing=10
        let items=choices.map{NSButton(checkboxWithTitle:$0,target:nil,action:nil)}
        for item in items{item.state = .on;stack.addArrangedSubview(item)}
        stack.frame=NSRect(origin:.zero,size:stack.fittingSize)
        a.accessoryView=stack
        a.addButton(withTitle:"取消")
        a.addButton(withTitle:"继续…")
        guard a.runModal() == .alertSecondButtonReturn else{return}
        let selected=items.map{$0.state == .on}
        let list=choices.indices.filter{selected[$0]}.map{"• "+choices[$0]}.joined(separator:"\n")
        guard confirm("确认断开全部线路并卸载？","将移到废纸篓的应用：\n"+Bundle.main.bundlePath+"\n"+(list.isEmpty ? "保留数据和授权。":"下列内容将永久删除，请先备份：\n"+list),"确认卸载") else{return}
        afterDisconnect {
            if selected[3]{try Cleanup.removeHelper();UserDefaults.standard.set(true,forKey:"helperRemoved")}
            if selected[1]{
                let keys=try Vault.accounts()
                if !selected[0]{
                    var profiles=try Profile.load()
                    for i in profiles.indices{profiles[i].credential=nil;profiles[i].keyCredential=nil;profiles[i].prefixCredential=nil}
                    try Profile.save(profiles)
                    self.vpn.profiles=profiles
                }
                try Vault.erase(keys)
                Vault.pending=[]
            }
            try Cleanup.cleanFiles(base:Profile.folder,profiles:selected[0],cache:selected[2])
            if selected[0]{
                self.vpn.profiles=[]
                self.vpn.lines=[]
            }
            if selected[2],let domain=Bundle.main.bundleIdentifier{
                UserDefaults.standard.removePersistentDomain(forName:domain)
                let library=FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library")
                for relative in ["Caches/"+domain,"Saved Application State/"+domain+".savedState"] {
                    let url=library.appendingPathComponent(relative)
                    if FileManager.default.fileExists(atPath:url.path){try FileManager.default.removeItem(at:url)}
                }
            }
            do{try FileManager.default.trashItem(at:Bundle.main.bundleURL,resultingItemURL:nil)}
            catch{self.message("请手动移除应用","所选清理已完成，请退出后在访达中将 \(Bundle.main.bundleURL.lastPathComponent) 移到废纸篓。")}
            NSApp.terminate(nil)
        }
    }
}

extension Delegate {
    @objc func diagnose() {
        guard !diagnosing else { return }
        NSApp.activate(ignoringOtherApps: true)
        let prompt = NSAlert()
        prompt.messageText = "网络诊断"
        prompt.informativeText = "使用系统 DNS 解析域名，检查最多 8 个 IPv4 地址的实际出口。不会连接目标网站，也不保存历史。"
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 26))
        field.placeholderString = "git.corp.example 或 10.80.5.20"
        prompt.accessoryView = field
        prompt.window.initialFirstResponder = field
        prompt.addButton(withTitle: "检查出口")
        prompt.addButton(withTitle: "取消")
        guard prompt.runModal() == .alertFirstButtonReturn else { return }
        let host = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        diagnosing = true
        Task { @MainActor in
            defer { diagnosing = false }
            do {
                let targets = try await Task.detached { try NetworkDiagnosis.lookup(host) }.value
                let report = targets.map { dst in
                    let device = dst.interface ?? "未找到路由"
                    let matches = vpn.indices.compactMap { i -> String? in
                        guard let net = vpn.lines[i].network, let route = net.match(dst.ip) else { return nil }
                        let state = net.interface == device ? "出口匹配" : "出口不符"
                        return "\(vpn.profiles[i].name) · \(route) → \(net.interface) · \(state)"
                    }
                    return (["\(dst.ip)  →  \(device)"] + (matches.isEmpty ? ["没有匹配的业务路由"] : matches)).joined(separator: "\n")
                }
                let upstream = vpn.indices.compactMap { i -> String? in
                    guard let net = vpn.lines[i].network, !net.servers.isEmpty else { return nil }
                    let suffix = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
                    guard net.full || net.domains.contains(where: { suffix == $0 || suffix.hasSuffix("." + $0) }) else { return nil }
                    return vpn.profiles[i].name + " · " + net.servers.joined(separator: ", ")
                }
                var text = report.joined(separator: "\n\n")
                if !upstream.isEmpty {
                    text += "\n\n匹配的 DNS 配置（实际应答来源可能不同）\n" + upstream.joined(separator: "\n")
                }
                message(host, text + "\n\n结果反映系统选路。代理或应用自带 DNS 可能使用其他出口。")
            } catch {
                message("无法完成诊断", error.localizedDescription)
            }
        }
    }
}
