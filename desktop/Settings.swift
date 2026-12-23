import AppKit

extension Delegate {
    func settingsMenu()->NSMenu {
        let menu=NSMenu(title:"设置")
        for (title,icon,action) in [
            ("凭据管理","key",#selector(credentials)),
            ("网络助手管理","shield.lefthalf.filled",#selector(networkSettings)),
            ("卸载 RouteLoom…","trash",#selector(uninstallApp))] {
            if icon=="trash"{menu.addItem(.separator())}
            let entry=menu.addItem(withTitle:title,action:action,keyEquivalent:"")
            entry.image=NSImage(systemSymbolName:icon,accessibilityDescription:nil)
            entry.target=self
        }
        return menu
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
        let a=NSAlert()
        a.messageText="凭据管理"
        a.informativeText="仅显示凭据类型，不读取密码。编辑或清除前请先断开对应线路。外部文件和证书副本不会被清除。"
        let picker=NSPopUpButton(frame:NSRect(x:0,y:0,width:350,height:28))
        for i in indices {
            let profile=vpn.profiles[i]
            picker.addItem(withTitle:profile.name+"  ·  "+profile.storageSummary)
        }
        if !indices.isEmpty{a.accessoryView=picker}
        else{a.informativeText="还没有线路。可打开“钥匙串访问”，搜索 local.yuaneg.routeloom 查看遗留条目。"}
        a.addButton(withTitle:"完成")
        a.addButton(withTitle:"编辑").isEnabled = !indices.isEmpty
        a.addButton(withTitle:"清除凭据…").isEnabled = !indices.isEmpty
        a.addButton(withTitle:"钥匙串访问")
        let result=a.runModal()
        if result.rawValue==1003 {
            if let url=NSWorkspace.shared.urlForApplication(withBundleIdentifier:"com.apple.keychainaccess"){
                NSWorkspace.shared.open(url)
            }else{message("钥匙串访问","请通过 Spotlight 搜索“钥匙串访问”，再搜索 local.yuaneg.routeloom。")}
            return
        }
        guard result == .alertSecondButtonReturn || result == .alertThirdButtonReturn,
              indices.indices.contains(picker.indexOfSelectedItem) else{return}
        let i=indices[picker.indexOfSelectedItem]
        guard vpn.indices.contains(i),vpn.jobs[i]==nil,!vpn.desired[i] else{
            message("线路仍在运行","请先断开这条线路。");return
        }
        if result == .alertSecondButtonReturn {vpn.edit(i);return}
        var p=vpn.profiles[i]
        guard !p.savedKeys.isEmpty else{message("没有已保存的钥匙串凭据","外部账号文件、TOTP 文件和证书不在清除范围内。");return}
        guard confirm("清除「"+p.name+"」的凭据？","将删除此线路独用的钥匙串密码和密钥。请先备份 TOTP 密钥，清除后需要重新填写。","清除凭据") else{return}
        do{
            let otherKeys=Set(vpn.indices.filter{$0 != i}.flatMap{vpn.profiles[$0].savedKeys})
            try Vault.erase(p.savedKeys.subtracting(otherKeys))
            p.credential=nil;p.keyCredential=nil;p.prefixCredential=nil
            var list=vpn.profiles
            list[i]=p
            try Profile.save(list.filter{!$0.id.isEmpty})
            vpn.profiles[i]=p
            vpn.details[i]="凭据已清除，请在编辑中重新填写"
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
                if vpn.jobs.allSatisfy({$0==nil}){break}
                try? await Task.sleep(nanoseconds:100_000_000)
            }
            do {
                guard vpn.jobs.allSatisfy({$0==nil}) else{throw Failure("仍有线路未停止，未执行清理，请稍后重试。")}
                try action()
            }catch{
                message("操作未完成","已执行的清理不会回滚。\n"+error.localizedDescription)
            }
        }
    }

    @objc func uninstallApp(){
        showPanel()
        let a=NSAlert()
        a.messageText="卸载 RouteLoom"
        a.informativeText="请选择要同时清理的内容。应用将移到废纸篓。用户数据清理仅限当前账号，外部原件不会删除。"
        let choices=["线路配置、导入的证书和私钥副本","钥匙串中的所有 RouteLoom 密码与密钥","路由缓存、TOTP 周期记录和偏好设置","网络助手和授权记录（本机所有用户）"]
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
                try Vault.erase(Vault.accounts())
                if !selected[0]{
                    var profiles=try Profile.load()
                    for i in profiles.indices{profiles[i].credential=nil;profiles[i].keyCredential=nil;profiles[i].prefixCredential=nil}
                    try Profile.save(profiles)
                    self.vpn.profiles=profiles
                }
            }
            try Cleanup.cleanFiles(base:Profile.folder,profiles:selected[0],cache:selected[2])
            if selected[0]{
                self.vpn.profiles=[]
                self.vpn.desired=[];self.vpn.jobs=[];self.vpn.pipes=[]
                self.vpn.details=[];self.vpn.since=[];self.vpn.state=[]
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
            catch{self.message("请手动移除应用","所选清理已完成，请退出后在访达中将 RouteLoom.app 移到废纸篓。")}
            NSApp.terminate(nil)
        }
    }
}
