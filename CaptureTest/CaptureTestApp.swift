import SwiftUI
import AVFoundation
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
struct CaptureView:View{
    @StateObject private var camera=CaptureController()
    @Environment(\.scenePhase) private var scenePhase
    @State private var sharing:CaptureShare?
    @State private var preparingShare=false
    @State private var shareNotice:String?
    private func share(_ entry:SavedCapture){
        guard !preparingShare else{return}
        preparingShare=true;shareNotice=nil
        camera.prepareShare(entry){result in
            preparingShare=false
            shareNotice=result?.notice ?? "元MOVを確認できないため共有しません。"
            sharing=result
        }
    }
    private var busy:Bool{[.checking,.starting,.recording,.stopping,.diagnosing].contains(camera.phase)}
    private func formatBytes(_ n:Int64?)->String{guard let n else{return "不明"};return ByteCountFormatter.string(fromByteCount:n,countStyle:.file)}
    var body:some View{
        ScrollView{
            VStack(spacing:12){
                Text("たまみるカメラ").font(.title2.bold())
                Text("空のマットを映して録画開始 → 球を置く → 打つ → 停止").font(.subheadline).multilineTextAlignment(.center)
                Text("置球済みでも録画できます（事前空き面は未確認）。").font(.caption).foregroundStyle(.secondary)
                CameraPreview(session:camera.session).frame(height:320).background(.black).clipShape(RoundedRectangle(cornerRadius:12)).accessibilityLabel("カメラのプレビュー")
                Text(camera.message).font(.subheadline).multilineTextAlignment(.center)
                Text("空き容量: "+formatBytes(camera.availableBytes)+" / 撮影フォルダ: "+formatBytes(camera.storedBytes)).font(.caption)
                if camera.canReprepare{Button("安全に再準備",action:camera.reprepare).buttonStyle(.bordered)}
                if !camera.options.isEmpty && !busy{
                    Picker("撮影形式",selection:Binding(get:{camera.selection ?? -1},set:{camera.selectFormat($0)})){
                        if camera.selection==nil{Text("未選択").tag(-1)}
                        ForEach(camera.options){Text($0.label).tag($0.id)}
                    }.pickerStyle(.menu)
                }
                if camera.phase == .starting{
                    Button(action:camera.stop){Label("録画開始を取消",systemImage:"xmark.circle").frame(maxWidth:.infinity).padding(12)}.font(.title2.bold()).buttonStyle(.borderedProminent).tint(.red)
                }else if camera.phase == .recording{
                    Button(action:camera.stop){Label("録画停止",systemImage:"stop.circle.fill").frame(maxWidth:.infinity).padding(12)}.font(.title2.bold()).buttonStyle(.borderedProminent).tint(.red)
                    Text("最大30秒。録画した元MOVは変換しません。").font(.caption)
                }else{
                    Button(action:camera.start){Label("録画開始",systemImage:"record.circle").frame(maxWidth:.infinity).padding(12)}.font(.title2.bold()).buttonStyle(.borderedProminent).disabled(camera.phase != .ready || preparingShare)
                }
                if [.checking,.starting,.stopping,.diagnosing].contains(camera.phase){ProgressView()}
                if let d=camera.diagnostics{
                    VStack(alignment:.leading,spacing:5){
                        Text("録画実績").font(.headline);Text(d.status)
                        if let fps=d.averageFPS{Text(String(format:"実測平均 %.2f fps",fps))}else{Text("実測FPS 不明")}
                        if let n=d.validWindows{Text("0.25秒・60元コマ窓: \(n)")}
                        if let n=d.badGaps{Text("不規則なコマ間隔: \(n)")}
                        if let e=d.error,!e.isEmpty{Text(e).font(.caption)}
                        if let w=d.recordingWarning{Text(w).font(.caption)}
                        Text("コマ条件のみの診断です。打撃や事前空き面は判定しません。").font(.caption)
                    }.frame(maxWidth:.infinity,alignment:.leading).padding().background(.gray.opacity(0.12)).clipShape(RoundedRectangle(cornerRadius:10))
                }
                if let entry=camera.latest,!busy{
                    Text(entry.completionLabel).font(.caption.bold())
                    Button{share(entry)}label:{Label(!entry.diagnosticAvailable ? "元MOVを共有（診断なし）":"MOVと診断を共有",systemImage:"square.and.arrow.up").frame(maxWidth:.infinity).padding(12)}.buttonStyle(.borderedProminent).disabled(preparingShare)
                    Text("共有先で「ファイルに保存」を選択できます。自動送信しません。").font(.caption)
                }
                if !camera.saved.isEmpty && !busy{
                    DisclosureGroup("以前の撮影 \(camera.saved.count)件"){
                        ForEach(camera.saved){entry in Button{share(entry)}label:{Label(entry.completionLabel+" "+entry.directory.lastPathComponent,systemImage:"folder").font(.caption).lineLimit(1)}.disabled(preparingShare)}
                    }
                }
                if preparingShare{ProgressView("共有する原本と診断を確認中")}
                if let shareNotice{Text(shareNotice).font(.caption.bold())}
                Text("暗所・温度上昇で実FPSが低下する場合があります。実績は録画後に確認。").font(.caption).foregroundStyle(.secondary)
                Text("容量が少ないときは「ファイル」→このiPhone内→たまみるカメラ→Capturesから必要な原本を退避後、不要分だけご自身で削除してください。").font(.caption).foregroundStyle(.secondary)
            }.padding()
        }.sheet(item:$sharing){payload in VStack{Text(payload.notice).font(.caption).padding();FileShare(urls:payload.urls)}}.task{camera.prepare()}
        .onChange(of:scenePhase){_,phase in if phase == .background{camera.setForeground(false)}else if phase == .active{camera.setForeground(true)}}
    }
}
@main struct CaptureTestApp:App{var body:some Scene{WindowGroup{CaptureView()}}}
