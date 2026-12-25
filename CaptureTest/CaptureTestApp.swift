import SwiftUI
import AVFoundation
import AVKit
import Combine
import UIKit
struct CameraPreview:UIViewRepresentable{
    let session:AVCaptureSession
    final class LayerView:UIView{
        override class var layerClass:AnyClass{AVCaptureVideoPreviewLayer.self}
        var preview:AVCaptureVideoPreviewLayer{layer as! AVCaptureVideoPreviewLayer}
    }
    func makeUIView(context:Context)->LayerView{
        let v=LayerView();v.backgroundColor = .black;v.preview.session=session;v.preview.videoGravity = .resizeAspect;return v
    }
    func updateUIView(_ v:LayerView,context:Context){if let c=v.preview.connection,c.isVideoOrientationSupported{c.videoOrientation = .portrait}}
}
struct FileShare:UIViewControllerRepresentable{
    let urls:[URL]
    func makeUIViewController(context:Context)->UIActivityViewController{UIActivityViewController(activityItems:urls,applicationActivities:nil)}
    func updateUIViewController(_ c:UIActivityViewController,context:Context){}
}
private enum GallerySheet:Identifiable {
    case playback(CapturePlayback),share(CaptureShare)
    var id:UUID{switch self{case .playback(let p):return p.id;case .share(let p):return p.id}}
}
private enum DeletionTarget {
    case capture(SavedCapture),pending(PendingCaptureDeletion),restore(PendingCaptureDeletion)
}
struct CaptureMoviePlayer:View {
    let movie:URL
    @Environment(\.scenePhase) private var scenePhase
    @State private var player:AVPlayer?
    @State private var failure:String?
    var body:some View {
        VStack(spacing:12){
            Text("撮影した元動画").font(.headline)
            if let player,let item=player.currentItem {
                VideoPlayer(player:player).frame(minHeight:260)
                    .onReceive(item.publisher(for:\.status)){status in if status == .failed{failure="動画を再生できません。元ファイルは保持しています。"}}
                    .onReceive(NotificationCenter.default.publisher(for:.AVPlayerItemFailedToPlayToEndTime,object:player.currentItem)){_ in failure="動画を再生できません。元ファイルは変更していません。"}
            }else if failure==nil{ProgressView("動画の準備中")}
            if let failure{Text(failure).foregroundStyle(.red)}
            Text("再生は確認用です。元MOVは変換しません。").font(.caption).foregroundStyle(.secondary)
        }.padding()
            .task {
                let asset=AVURLAsset(url:movie)
                do{
                    guard try await asset.load(.isPlayable),!Task.isCancelled else{
                        if !Task.isCancelled{failure="この動画は再生できません。元ファイルは保持しています。"};return
                    }
                    let new=AVPlayer(playerItem:AVPlayerItem(asset:asset));player=new
                    if scenePhase == .active{new.play()}
                }catch{if !Task.isCancelled{failure="動画を読み込めません。元ファイルは保持しています。"}}
            }
            .onChange(of:scenePhase){_,value in if value != .active{player?.pause()}}
            .onDisappear{player?.pause();player?.replaceCurrentItem(with:nil);player=nil}
    }
}
private enum CaptureScreen{case camera,gallery,settings,diagnostics}
struct CaptureView:View{
    @StateObject private var camera=CaptureController()
    @Environment(\.scenePhase) private var scenePhase
    @State private var presentation:GallerySheet?
    @State private var activeLease:UUID?
    @State private var performing=false
    @State private var notice:String?
    @State private var deletion:DeletionTarget?
    @State private var confirmDelete=false
    @State private var screen:CaptureScreen = .camera
    private var busy:Bool{[.checking,.starting,.recording,.stopping,.diagnosing].contains(camera.phase)}
    private var galleryDisabled:Bool{busy || performing || camera.galleryActive || confirmDelete}
    private var formatName:String{camera.options.first(where:{$0.id==camera.selection})?.label ?? "未設定"}
    private func play(_ entry:SavedCapture){
        guard !galleryDisabled else{return}
        performing=true;notice=nil
        camera.preparePlayback(entry){result in
            performing=false
            if let result {activeLease=result.id;presentation = .playback(result)}
            else{notice="元動画を開けません。録画・保存状態やファイルを確認してください。"}
        }
    }
    private func share(_ entry:SavedCapture){
        guard !galleryDisabled else{return}
        performing=true;notice=nil
        camera.prepareShare(entry){result in
            performing=false
            if let result {activeLease=result.id;presentation = .share(result)}
            else{notice="元MOVを確認できないため共有しません。"}
        }
    }
    private func requestDelete(_ target:DeletionTarget){
        guard !galleryDisabled else{return}
        deletion=target;confirmDelete=true
    }
    private func remove(_ target:DeletionTarget){
        guard !busy,!performing,!camera.galleryActive else{notice="録画・保存・共有・再生中は削除できません。";return}
        performing=true;notice=nil
        let finished:(String)->Void={result in performing=false;notice=result;deletion=nil}
        switch target{
        case .capture(let entry):camera.deleteCapture(entry,completion:finished)
        case .pending(let entry):camera.retryDeletion(entry,completion:finished)
        case .restore(let entry):camera.restorePending(entry,completion:finished)
        }
    }
    private func formatBytes(_ n:Int64?)->String{guard let n else{return "不明"};return ByteCountFormatter.string(fromByteCount:n,countStyle:.file)}
    private func dateLabel(_ date:Date?)->String{guard let date else{return "日時不明"};return date.formatted(date:.abbreviated,time:.shortened)}
    private func row(_ entry:SavedCapture,latest:Bool=false)->some View{
        VStack(alignment:.leading,spacing:8){
            HStack {
                Text(latest ? "直前の動画":dateLabel(entry.created)).font(.headline)
                Spacer();Text(formatBytes(entry.bytes)).font(.caption).foregroundStyle(.secondary)
            }
            if latest{Text(dateLabel(entry.created)).font(.caption).foregroundStyle(.secondary)}
            Text(entry.completionLabel).font(.caption)
            ViewThatFits(in:.horizontal){
                HStack(spacing:8){rowActions(entry)}
                VStack(spacing:8){rowActions(entry)}
            }.disabled(galleryDisabled)
        }.padding(12).frame(maxWidth:.infinity,alignment:.leading)
            .background(.gray.opacity(0.12)).clipShape(RoundedRectangle(cornerRadius:10))
    }
    @ViewBuilder private func rowActions(_ entry:SavedCapture)->some View{
        Button{play(entry)}label:{Label("再生",systemImage:"play.fill").frame(minHeight:44).frame(maxWidth:.infinity)}.buttonStyle(.borderedProminent)
        Button{share(entry)}label:{Label(entry.diagnosticAvailable ? "MOV＋診断を共有":"元MOVを共有",systemImage:"square.and.arrow.up").frame(minHeight:44).frame(maxWidth:.infinity)}.buttonStyle(.bordered)
        Button(role:.destructive){requestDelete(.capture(entry))}label:{Label("削除",systemImage:"trash").frame(minHeight:44).frame(maxWidth:.infinity)}.buttonStyle(.bordered)
    }
    private var phaseLabel:String{
        switch camera.phase{
        case .ready:return "240fps設定済み"
        case .recording:return "録画中"
        case .starting:return "開始を確認中"
        case .stopping:return "停止処理中"
        case .diagnosing:return "保存・確認中"
        case .checking:return "準備中"
        case .unavailable:return "撮影できません"
        }
    }
    private var recordingControl:some View{
        VStack(spacing:5){
            HStack{
                Text(phaseLabel).font(.headline).foregroundStyle(camera.phase == .recording ? Color.red:Color.primary)
                if [.checking,.starting,.stopping,.diagnosing].contains(camera.phase){ProgressView()}
                Spacer(minLength:0)
            }
            if camera.phase == .recording{
                TimelineView(.periodic(from:.now,by:1)){_ in
                    let elapsed=camera.recordingStartedUptime.map{Int(max(0,min(30,ProcessInfo.processInfo.systemUptime-$0)))} ?? 0
                    Text("約 \(elapsed) 秒 / 最大30秒").font(.caption).monospacedDigit().frame(maxWidth:.infinity,alignment:.leading)
                }
            }
            // Message scrolls at large text/small heights. It never pushes record/stop off-screen.
            ScrollView{Text(camera.message).font(.caption).frame(maxWidth:.infinity,alignment:.leading)}
                .frame(maxHeight:66).fixedSize(horizontal:false,vertical:true)
            if camera.phase == .starting{
                Button(action:camera.stop){Label("録画開始を取消",systemImage:"xmark.circle").frame(minHeight:44).frame(maxWidth:.infinity)}.font(.headline).buttonStyle(.borderedProminent).tint(.red)
            }else if camera.phase == .recording{
                Button(action:camera.stop){Label("録画停止",systemImage:"stop.circle.fill").frame(minHeight:44).frame(maxWidth:.infinity)}.font(.headline).buttonStyle(.borderedProminent).tint(.red)
            }else{
                Button(action:camera.start){Label("録画開始",systemImage:"record.circle").frame(minHeight:44).frame(maxWidth:.infinity)}.font(.headline).buttonStyle(.borderedProminent).tint(.red)
                    .disabled(camera.phase != .ready || performing || camera.galleryActive || confirmDelete)
            }
            if camera.canReprepare{
                Button("安全に再準備",action:camera.reprepare).buttonStyle(.bordered).disabled(camera.galleryActive || performing)
            }
        }.padding(10).background(.regularMaterial)
    }
    private var cameraHeader:some View{
        VStack(spacing:5){
            HStack{
                Text("たまみるカメラ").font(.headline).lineLimit(1)
                Spacer(minLength:0)
                Button{screen = .gallery}label:{Image(systemName:"film").frame(minWidth:44,minHeight:44)}
                    .accessibilityLabel("撮影済み動画 \(camera.saved.count) 件").disabled(galleryDisabled)
                Button{screen = .settings}label:{Image(systemName:"gearshape").frame(minWidth:44,minHeight:44)}
                    .accessibilityLabel("撮影設定").disabled(galleryDisabled)
            }
            if !busy {
                ViewThatFits(in:.horizontal){
                    HStack(spacing:8){quickActions}
                    VStack(spacing:4){quickActions}
                }
            }
        }.padding(.horizontal,10).background(.regularMaterial)
    }
    @ViewBuilder private var quickActions:some View{
        if let entry=camera.latest{
            Button{play(entry)}label:{Label("直前を再生",systemImage:"play.fill").frame(minHeight:36)}
                .buttonStyle(.bordered).disabled(galleryDisabled)
        }
        Button{screen = .diagnostics}label:{Label("診断",systemImage:"chart.bar").frame(minHeight:36)}
            .buttonStyle(.bordered).disabled(galleryDisabled || camera.diagnostics==nil)
        Button{screen = .gallery}label:{Label("動画 \(camera.saved.count)件",systemImage:"film").frame(minHeight:36)}
            .buttonStyle(.bordered).disabled(galleryDisabled)
    }
    private var cameraScreen:some View{
        ZStack{
            Color.black
            // Preview occupies the available area, including small phones; resizeAspect preserves the recorded framing.
            CameraPreview(session:camera.session).frame(maxWidth:.infinity,maxHeight:.infinity)
                .accessibilityLabel("カメラのプレビュー")
            if performing{ProgressView("処理中").padding().background(.regularMaterial).clipShape(RoundedRectangle(cornerRadius:8))}
            else if let notice{
                VStack(spacing:8){
                    Text(notice).font(.caption)
                    Button("閉じる"){self.notice=nil}.buttonStyle(.bordered)
                }.padding().background(.regularMaterial).clipShape(RoundedRectangle(cornerRadius:8))
            }
        }
        .safeAreaInset(edge:.top,spacing:0){cameraHeader}
        .safeAreaInset(edge:.bottom,spacing:0){recordingControl}
    }
    private func pageHeader(_ title:String)->some View{
        HStack{
            Button{screen = .camera}label:{Label("カメラ",systemImage:"chevron.left").frame(minHeight:44)}
                .disabled(performing || camera.galleryActive || confirmDelete)
            Spacer(minLength:0);Text(title).font(.headline)
        }.padding(.horizontal).background(.regularMaterial)
    }
    private var galleryScreen:some View{
        ScrollView{
            VStack(spacing:12){
                HStack{
                    Text("撮影済み動画 \(camera.saved.count)件").font(.headline)
                    Spacer();Button{camera.refreshGallery()}label:{Label("更新",systemImage:"arrow.clockwise")}.disabled(galleryDisabled)
                }
                VStack(alignment:.leading,spacing:4){
                    Text("空き容量: "+formatBytes(camera.availableBytes)+" / 撮影フォルダ: "+formatBytes(camera.storedBytes))
                    Text("30秒撮影の事前目安: "+formatBytes(camera.requiredBytes)+"（保存成功を保証する数値ではありません）")
                    Text(camera.capacityEvidenceCount==0 ? "同形式の有効な実績なし・暫定目安":"同形式の有効な直近実績 \(camera.capacityEvidenceCount) 件を反映")
                }.font(.caption).frame(maxWidth:.infinity,alignment:.leading)
                if performing{ProgressView("処理中")}
                if let notice{Text(notice).font(.caption.bold()).frame(maxWidth:.infinity,alignment:.leading)}
                if busy{Text("録画・保存中は動画の再生、共有、削除ができません。").font(.caption).foregroundStyle(.secondary)}
                if let entry=camera.latest{row(entry,latest:true)}
                if let error=camera.galleryScanError{Text(error).font(.caption).foregroundStyle(.red)}
                if camera.saved.isEmpty && camera.galleryScanError==nil{Text("保存済み動画はありません。").font(.caption).foregroundStyle(.secondary)}
                LazyVStack(spacing:8){
                    ForEach(camera.saved.filter{$0.id != camera.latest?.id}){row($0)}
                }
                if !camera.pendingDeletions.isEmpty{
                    VStack(alignment:.leading,spacing:8){
                        Text("削除待ち \(camera.pendingDeletions.count)件").font(.headline)
                        Text("前回の削除が完了していません。残りのファイルは保全しています。戻す操作は既存フォルダを上書きしません。").font(.caption)
                        ForEach(camera.pendingDeletions){item in
                            VStack(alignment:.leading,spacing:4){
                                Text("削除待ち: "+String(item.directory.lastPathComponent.suffix(8))).font(.caption)
                                Button{requestDelete(.restore(item))}label:{Label("残存ファイルを戻す",systemImage:"arrow.uturn.backward").frame(minHeight:44)}.buttonStyle(.bordered)
                                Button(role:.destructive){requestDelete(.pending(item))}label:{Label("残りを削除",systemImage:"trash").frame(minHeight:44)}.buttonStyle(.bordered)
                            }.disabled(galleryDisabled)
                        }
                    }.frame(maxWidth:.infinity,alignment:.leading)
                }
                Text("共有先で「ファイルに保存」を選択できます。確認できた元MOVと診断をまとめて共有します。自動送信しません。").font(.caption).foregroundStyle(.secondary)
            }.padding()
        }.safeAreaInset(edge:.top){pageHeader("動画一覧")}
    }
    private var settingsScreen:some View{
        ScrollView{
            VStack(alignment:.leading,spacing:12){
                Text("撮影形式: "+formatName).font(.headline)
                if !camera.options.isEmpty{
                    Picker("撮影形式",selection:Binding(get:{camera.selection ?? -1},set:{camera.selectFormat($0)})){
                        if camera.selection==nil{Text("未選択").tag(-1)}
                        ForEach(camera.options){Text($0.label).tag($0.id)}
                    }.pickerStyle(.menu).disabled(galleryDisabled)
                }
                Text("空のマットを映して録画開始 → 球を置く → 打つ → 停止").font(.subheadline)
                Text("置球済みでも録画できます（事前空き面は未確認）。").font(.caption)
                Text("暗所・温度上昇で実FPSが低下する場合があります。実績は録画後に確認。").font(.caption).foregroundStyle(.secondary)
                Text("空き容量: "+formatBytes(camera.availableBytes)+" / 30秒撮影の事前目安: "+formatBytes(camera.requiredBytes)).font(.caption)
                Text(camera.capacityEvidenceCount==0 ? "同形式の有効な実績なし・暫定目安":"同形式の有効な直近実績 \(camera.capacityEvidenceCount) 件を反映").font(.caption)
            }.padding().frame(maxWidth:.infinity,alignment:.leading)
        }.safeAreaInset(edge:.top){pageHeader("撮影設定")}
    }
    private var diagnosticsScreen:some View{
        ScrollView{
            VStack(alignment:.leading,spacing:10){
                Text("直前の録画診断").font(.headline)
                if let d=camera.diagnostics{
                    Text(d.status)
                    if let fps=d.averageFPS{Text(String(format:"実測平均 %.2f fps",fps))}else{Text("実測FPS 不明")}
                    if let n=d.validWindows{Text("0.25秒・60元コマ窓（間隔許容±10%）: \(n)")}
                    if d.sourcePTSComplete,d.averageFPS != nil,d.exactRelativeTicks.count>=2{
                        let gaps=zip(d.exactRelativeTicks,d.exactRelativeTicks.dropFirst()).map{$0.1-$0.0}
                        Text("理想等間隔（厳密2500tick）: \(gaps.filter{$0==2500}.count)/\(gaps.count) 間隔")
                        Text("許容間隔（2250〜2750tick）: \(gaps.filter{(Int64(2250)...Int64(2750)).contains($0)}.count)/\(gaps.count) 間隔")
                    }else{Text("厳密等間隔: 不明")}
                    if let n=d.badGaps{Text("不規則なコマ間隔: \(n)")}
                    if let e=d.error,!e.isEmpty{Text(e).font(.caption)}
                    if let w=d.recordingWarning{Text(w).font(.caption)}
                    Text("コマ条件のみの診断です。正常区間が存在しても、打撃時点のコマ条件や事前空き面は確認していません。").font(.caption)
                }else{Text("診断を確認できません。診断がある動画は共有時にJSONを確認できます。").font(.caption)}
            }.padding().frame(maxWidth:.infinity,alignment:.leading)
        }.safeAreaInset(edge:.top){pageHeader("録画診断")}
    }
    private var confirmationTitle:String{
        if case .restore?=deletion{return "残存ファイルを戻しますか？"}
        return "動画を削除しますか？"
    }
    var body:some View{
        Group{
            switch screen{
            case .camera:cameraScreen
            case .gallery:galleryScreen
            case .settings:settingsScreen
            case .diagnostics:diagnosticsScreen
            }
        }
        .sheet(item:$presentation,onDismiss:{
            if let id=activeLease{camera.finishGallery(id);activeLease=nil}
        }){item in
            switch item{
            case .playback(let payload):CaptureMoviePlayer(movie:payload.movie)
            case .share(let payload):VStack{Text(payload.notice).font(.caption).padding();FileShare(urls:payload.urls)}
            }
        }
        .alert(confirmationTitle,isPresented:$confirmDelete,presenting:deletion){target in
            if case .restore=target{Button("残存ファイルを戻す"){remove(target)}}
            else{Button("削除する",role:.destructive){remove(target)}}
            Button("キャンセル",role:.cancel){deletion=nil}
        }message:{target in
            switch target{
            case .capture(let entry):Text(dateLabel(entry.created)+" の元MOVと付随する診断をこのiPhoneから削除します。元に戻せません。")
            case .pending:Text("削除待ちの残りのファイルをこのiPhoneから削除します。元に戻せません。")
            case .restore:Text("残存ファイルを撮影フォルダへ戻します。既存フォルダを上書きせず、削除済みファイルは復元できません。")
            }
        }
        .task{camera.prepare()}
        .onChange(of:camera.phase){_,phase in if [.starting,.recording,.stopping,.diagnosing].contains(phase){screen = .camera}}
        .onChange(of:scenePhase){_,phase in if phase == .background{camera.setForeground(false)}else if phase == .active{camera.setForeground(true)}}
    }
}
@main struct CaptureTestApp:App{var body:some Scene{WindowGroup{CaptureView()}}}
