import AVFoundation
import Foundation
import Combine

enum CapturePhase: Equatable { case checking,ready,unavailable,starting,recording,stopping,diagnosing }
struct CameraFormatOption: Identifiable { let id:Int;let label:String }
struct SavedCapture: Identifiable {
    let directory:URL, movie:URL
    let diagnosticAvailable:Bool
    let completionLabel:String
    var id:URL {directory}

}
struct CaptureShare: Identifiable {
    let id=UUID()
    let urls:[URL]
    let notice:String
}
final class CaptureController:NSObject,ObservableObject,AVCaptureFileOutputRecordingDelegate {
    let session=AVCaptureSession()
    @Published private(set) var phase:CapturePhase = .checking
    @Published private(set) var message="カメラを確認中"
    @Published private(set) var options:[CameraFormatOption]=[]
    @Published private(set) var selection:Int?
    @Published private(set) var latest:SavedCapture?
    @Published private(set) var saved:[SavedCapture]=[]
    @Published private(set) var diagnostics:MovieDiagnostics?
    @Published private(set) var availableBytes:Int64?
    @Published private(set) var storedBytes:Int64?
    @Published private(set) var canReprepare=false
    private var uiGeneration:UUID? // main-thread advisory watchdog only
    private let queue=DispatchQueue(label:"CaptureTest.camera")
    private let inspectQueue=DispatchQueue(label:"CaptureTest.file")
    private var output=AVCaptureMovieFileOutput()
    private var device:AVCaptureDevice?
    private var formats:[AVCaptureDevice.Format]=[]
    private var index:Int?
    private var state:CapturePhase = .checking // only camera queue accesses
    private var foreground=true,pendingStop=false,loadedSaved=false
    private var active:URL?, generation:UUID?
    private var started=false,stopIssued=false,cancelled=false,timedOut=false,needsReprepare=false
    private struct Marker:Codable{let generation:String;let state:String;let reason:String?}
    private static let startWait=6.0,stopWait=8.0,durationWait=32.0
    private var snapshots:[SettingSnapshot]=[]
    private var snapshotClock=SettingsElapsedClock() // camera queue; reset for each take
    private var timer:DispatchSourceTimer?
    private var observers:[NSObjectProtocol]=[]
    private let target=CMTime(value:1,timescale:240)
    override init(){
        super.init()
        let nc=NotificationCenter.default
        observers.append(nc.addObserver(forName:AVCaptureSession.wasInterruptedNotification,object:session,queue:nil){[weak self] _ in self?.queue.async{self?.interrupt("カメラ中断")}})
        observers.append(nc.addObserver(forName:AVCaptureSession.interruptionEndedNotification,object:session,queue:nil){[weak self] _ in self?.queue.async{self?.resume()}})
        observers.append(nc.addObserver(forName:AVCaptureSession.runtimeErrorNotification,object:session,queue:nil){[weak self] _ in self?.queue.async{self?.interrupt("カメラ実行エラー")}})
    }
    deinit {observers.forEach{NotificationCenter.default.removeObserver($0)};timer?.cancel()}
    private func publish(_ p:CapturePhase,_ text:String){
        state=p;let token=generation
        let offer=(p == .unavailable && needsReprepare)
        DispatchQueue.main.async{self.phase=p;self.message=text;self.uiGeneration=token;self.canReprepare=offer}
    }
    private static func root()throws->URL{
        var d=try FileManager.default.url(for:.documentDirectory,in:.userDomainMask,appropriateFor:nil,create:true).appendingPathComponent("Captures",isDirectory:true)
        try FileManager.default.createDirectory(at:d,withIntermediateDirectories:true)
        var privacy=URLResourceValues();privacy.isExcludedFromBackup=true;try d.setResourceValues(privacy)
        return d
    }
    private static func markerURL(_ d:URL)->URL {d.appendingPathComponent("recording-state.json")}
    private static func marker(_ d:URL,generation:UUID,state:String,reason:String?=nil)throws{
        let m=Marker(generation:generation.uuidString,state:state,reason:reason)
        try JSONEncoder().encode(m).write(to:markerURL(d),options:.atomic)
    }
    private static func readMarker(_ d:URL)->Marker?{
        guard let bytes=DiagnosticExport.boundedData(markerURL(d),limit:16384),
              let parsed=try? JSONSerialization.jsonObject(with:bytes),let object=parsed as? [String:Any],
              Set(object.keys).isSubset(of:["generation","state","reason"]),
              let m=try? JSONDecoder().decode(Marker.self,from:bytes),m.generation==d.lastPathComponent else{return nil}
        return m
    }
    private static func validatedReport(_ d:URL,marker:Marker?)->MovieDiagnostics?{
        guard let marker,let data=DiagnosticExport.boundedData(metadataURL(d),limit:4*1024*1024) else{return nil}
        return DiagnosticExport.validated(data,generation:marker.generation,movieName:movieURL(d).lastPathComponent,markerState:marker.state)
    }
    private static func label(_ marker:Marker?,diagnosticAvailable:Bool)->String{
        guard let m=marker else{return "状態不明・診断未確認／共有対象外"}
        if m.state=="complete" && diagnosticAvailable{return "録画完了・診断形式／識別子一致（内容未検証）"}
        if m.state=="cancelled_or_partial" && diagnosticAvailable{return "取消／部分録画・診断形式／識別子一致（参考）"}
        if m.state=="cancelled_or_partial"{return "取消／部分録画・診断共有対象外"}
        if m.state=="complete" || m.state=="complete_diagnostic_unknown"{return diagnosticAvailable ? "録画完了・診断形式／識別子一致（計測不明）":"録画完了・診断共有対象外"}
        return "未完了・診断共有対象外"
    }
    private static func capacity(_ root:URL)->Int64?{
        guard let n=try? root.resourceValues(forKeys:[.volumeAvailableCapacityKey]).volumeAvailableCapacity,n>=0 else{return nil}
        return Int64(n)
    }
    private static func total(_ root:URL)->Int64?{
        var failed=false
        guard let e=FileManager.default.enumerator(at:root,includingPropertiesForKeys:[.isRegularFileKey,.isDirectoryKey,.isSymbolicLinkKey,.fileSizeKey],options:[.skipsHiddenFiles],errorHandler:{_,_ in failed=true;return false}) else{return nil}
        var sum:Int64=0
        for case let u as URL in e{
            guard let v=try? u.resourceValues(forKeys:[.isRegularFileKey,.isDirectoryKey,.isSymbolicLinkKey,.fileSizeKey]) else{return nil}
            guard v.isSymbolicLink==false,let regular=v.isRegularFile,let directory=v.isDirectory, regular != directory else{return nil}
            if regular{
                guard let n=v.fileSize,n>=0 else{return nil}
                let (next,over)=sum.addingReportingOverflow(Int64(n));if over{return nil};sum=next
            }
        }
        return failed ? nil:sum
    }
    private static func movieURL(_ d:URL)->URL {d.appendingPathComponent("capture-"+d.lastPathComponent+".mov")}
    private static func metadataURL(_ d:URL)->URL {d.appendingPathComponent("capture-"+d.lastPathComponent+"-diagnostic.json")}
    private static func entry(_ d:URL)->SavedCapture?{
        let movie=movieURL(d)
        guard let a=try? FileManager.default.attributesOfItem(atPath:movie.path),let n=a[.size] as? NSNumber,n.int64Value>0 else{return nil}
        let marker=readMarker(d),report=validatedReport(d,marker:marker)
        let available=report?.movieSHA256 != nil && report?.movieBytes==n.int64Value
        return SavedCapture(directory:d,movie:movie,diagnosticAvailable:available,completionLabel:label(marker,diagnosticAvailable:available))
    }
    func prepareShare(_ capture:SavedCapture,completion:@escaping (CaptureShare?)->Void){
        // List eligibility is advisory; read again at tap + pair with MOV hash.
        // UIKit receives a private typed copy, never mutable source JSON URL.
        inspectQueue.async{
            let d=capture.directory,movie=Self.movieURL(d)
            guard capture.movie==movie,let values=try? movie.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey,.fileSizeKey]),
                  values.isRegularFile==true,values.isSymbolicLink==false,(values.fileSize ?? 0)>0 else{
                DispatchQueue.main.async{completion(nil)};return
            }
            var result=CaptureShare(urls:[movie],notice:"診断は安全に確認できないため除外し、元MOVのみ共有します。")
            if let marker=Self.readMarker(d),let report=Self.validatedReport(d,marker:marker),
               DiagnosticExport.matchesMovie(report,movie),
               let current=Self.readMarker(d),current.generation==marker.generation,current.state==marker.state,
               let copy=DiagnosticExport.shareCopy(report,name:Self.metadataURL(d).lastPathComponent){
                result=CaptureShare(urls:[movie,copy],notice:"元MOVと形式・照合が一致した診断を共有します。計測内容の再解析・真正性確認はしていません。警告・エラーの詳細は端末内原本に残します。")
            }
            let final=result
            DispatchQueue.main.async{completion(final)}
        }
    }
    private func refresh(initial:Bool=false){
        let entries:[SavedCapture];let rootURL=try? Self.root()
        if let root=rootURL,let dirs=try? FileManager.default.contentsOfDirectory(at:root,includingPropertiesForKeys:[.creationDateKey],options:[.skipsHiddenFiles]){
            entries=dirs.sorted{((try? $0.resourceValues(forKeys:[.creationDateKey]).creationDate) ?? .distantPast) > ((try? $1.resourceValues(forKeys:[.creationDateKey]).creationDate) ?? .distantPast)}.filter{Self.movieURL($0) != self.active}.compactMap(Self.entry)
        }else{entries=[]}
        let free=rootURL.flatMap(Self.capacity),used=rootURL.flatMap(Self.total)
        DispatchQueue.main.async{self.saved=entries;self.availableBytes=free;self.storedBytes=used
            if initial && self.latest==nil{self.latest=entries.first}
            else if let current=self.latest{self.latest=entries.first(where:{$0.id==current.id});if self.latest==nil{self.diagnostics=nil}}}
    }
    func prepare(){
        queue.async{let initial = !self.loadedSaved;self.loadedSaved=true;self.refresh(initial:initial)}
        switch AVCaptureDevice.authorizationStatus(for:.video){
        case .authorized:queue.async{self.configure()}
        case .notDetermined:AVCaptureDevice.requestAccess(for:.video){ok in self.queue.async{if ok{self.configure()}else{self.publish(.unavailable,"カメラの許可が必要です。設定で許可してください。")}}}
        default:queue.async{self.publish(.unavailable,"カメラの許可が必要です。設定で許可してください。")}
        }
    }
    private func supports240(_ f:AVCaptureDevice.Format)->Bool{
        f.videoSupportedFrameRateRanges.contains{r in r.minFrameRate<=240 && r.maxFrameRate>=240 && CMTimeCompare(r.minFrameDuration,target)<=0 && CMTimeCompare(target,r.maxFrameDuration)<=0}
    }
    private func configure(){
        if device != nil{resume();return}
        guard let d=AVCaptureDevice.default(.builtInWideAngleCamera,for:.video,position:.back),
              let input=try? AVCaptureDeviceInput(device:d)else{publish(.unavailable,"背面カメラを使用できません");return}
        let supported=d.formats.filter(supports240).sorted{
            let a=CMVideoFormatDescriptionGetDimensions($0.formatDescription),b=CMVideoFormatDescriptionGetDimensions($1.formatDescription)
            let ap=a.width==1920 && a.height==1080,bp=b.width==1920 && b.height==1080
            if ap != bp{return ap};return Int64(a.width)*Int64(a.height)>Int64(b.width)*Int64(b.height)
        }
        guard !supported.isEmpty else{publish(.unavailable,"この背面カメラに240fps対応形式がありません。録画できません");return}
        session.beginConfiguration()
        guard session.canAddInput(input)else{session.commitConfiguration();publish(.unavailable,"カメラ入力を追加できません");return}
        session.addInput(input)
        guard session.canSetSessionPreset(.inputPriority)else{session.removeInput(input);session.commitConfiguration();publish(.unavailable,"入力優先のカメラ設定ができません");return}
        session.sessionPreset = .inputPriority
        guard session.canAddOutput(output)else{session.removeInput(input);session.commitConfiguration();publish(.unavailable,"MOV録画出力を追加できません");return}
        session.addOutput(output);session.commitConfiguration()
        device=d;formats=supported
        let labels=supported.enumerated().map{i,f -> CameraFormatOption in let z=CMVideoFormatDescriptionGetDimensions(f.formatDescription);return .init(id:i,label:"\(z.width)×\(z.height) / 240fps 形式\(i+1)")}
        DispatchQueue.main.async{self.options=labels}
        select(0)
    }
    func selectFormat(_ i:Int){queue.async{self.select(i)}}
    private func select(_ i:Int){
        guard [.ready,.unavailable,.checking].contains(state),active==nil,!needsReprepare,let d=device,formats.indices.contains(i)else{return}
        publish(.checking,"240fpsを設定中")
        do{
            try d.lockForConfiguration();defer{d.unlockForConfiguration()}
            d.activeFormat=formats[i];d.activeVideoMinFrameDuration=target;d.activeVideoMaxFrameDuration=target
            if d.isExposureModeSupported(.continuousAutoExposure){d.exposureMode = .continuousAutoExposure}
        }catch{index=nil;publish(.unavailable,"240fps設定に失敗しました");return}
        if let c=output.connection(with:.video){
            if c.isVideoStabilizationSupported{c.preferredVideoStabilizationMode = .off}
            if c.isVideoOrientationSupported{c.videoOrientation = .portrait}
        }
        index=i;DispatchQueue.main.async{self.selection=i}
        if foreground && !session.isRunning{session.startRunning()}
        guard exact240(),session.isRunning,foreground else{publish(.unavailable,"240fps読み戻しまたはカメラ起動に失敗しました");return}
        publish(.ready,"240fps設定済み（実績は録画後に診断）")
    }
    private func exact240()->Bool{
        guard let d=device,let i=index,formats.indices.contains(i),d.activeFormat==formats[i],output.connection(with:.video)?.isActive==true else{return false}
        return CMTimeCompare(d.activeVideoMinFrameDuration,target)==0 && CMTimeCompare(d.activeVideoMaxFrameDuration,target)==0
    }
    func start(){queue.async{
        guard self.state == .ready,self.active==nil,!self.needsReprepare,!self.output.isRecording,self.foreground else{return}
        guard self.exact240(),self.session.isRunning,let d=self.device else{self.publish(.unavailable,"設定を維持できず録画しません");return}
        do{
            let root=try Self.root()
            if let free=Self.capacity(root),free==0{self.publish(.ready,"空き容量がありません。ファイルから不要な撮影を整理してください");self.refresh();return}
            let gen=UUID(),dir=root.appendingPathComponent(gen.uuidString,isDirectory:true)
            try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false)
            try Self.marker(dir,generation:gen,state:"pending")
            let url=Self.movieURL(dir)
            self.active=url;self.generation=gen;self.pendingStop=false;self.started=false;self.stopIssued=false;self.cancelled=false;self.timedOut=false;self.snapshots=[SettingSnapshot(d,stage:"beforeRecordingRequest",elapsedSeconds:self.snapshotClock.begin(at:ProcessInfo.processInfo.systemUptime))]
            DispatchQueue.main.async{self.diagnostics=nil;self.latest=nil}
            self.output.maxRecordedDuration=CMTime(seconds:30,preferredTimescale:600)
            self.publish(.starting,"録画開始を確認中。取消できます")
            self.schedule(.starting,id:gen,after:Self.startWait)
            self.output.startRecording(to:url,recordingDelegate:self)
        }catch{self.publish(.ready,"保存先を作れません。録画していません")}
    }}
    func stop(){queue.async{self.stopOnQueue()}}
    private func matches(_ url:URL,_ reportedOutput:AVCaptureFileOutput)->Bool{
        guard let g=generation else{return false}
        return active==url && reportedOutput === output && UUID(uuidString:url.deletingLastPathComponent().lastPathComponent)==g
    }
    private func schedule(_ expected:CapturePhase,id:UUID,after seconds:Double){
        queue.asyncAfter(deadline:.now()+seconds){[weak self] in
            guard let self,self.generation==id,self.state==expected else{return}
            if expected == .starting || expected == .recording{
                self.timedOut=true
                self.requestStop(cancel:expected == .starting,reason:"完了通知を確認できないため、安全停止を確認中")
            }else if expected == .stopping{self.timeoutStop()}
        }
        // Advisory main-thread deadline remains visible even if AVFoundation
        // itself blocks the camera queue. It never authorizes another take.
        DispatchQueue.main.asyncAfter(deadline:.now()+seconds+1){[weak self] in
            guard let self,self.uiGeneration==id,self.phase==expected else{return}
            self.phase = .unavailable;self.canReprepare=false
            self.message="録画状態を確認できません。安全停止待ち。再準備できなければアプリを再起動してください。"
        }
    }
    private func issueStopIfRecording(){
        if output.isRecording && !stopIssued {stopIssued=true;output.stopRecording()}
    }
    private func stopOnQueue(){
        guard state == .starting || state == .recording else{return}
        requestStop(cancel:state == .starting,reason:state == .starting ? "開始取消中":"録画停止中")
    }
    private func requestStop(cancel:Bool,reason:String){
        guard let g=generation,state == .starting || state == .recording else{return}
        pendingStop=true;cancelled=cancelled || cancel
        publish(.stopping,reason);schedule(.stopping,id:g,after:Self.stopWait)
        issueStopIfRecording()
    }
    private func timeoutStop(){
        guard let g=generation,let url=active else{return}
        timedOut=true;needsReprepare=true;timer?.cancel();timer=nil
        try? Self.marker(url.deletingLastPathComponent(),generation:g,state:"timeout_unknown",reason:"完了通知なし")
        // Publish nonbusy first; native stop may itself block. No new take,
        // no file inspection, no successful status until safely handled.
        publish(.unavailable,"停止完了を確認できません。元MOVは保全します。再準備または再起動してください。")
        issueStopIfRecording()
        if session.isRunning{session.stopRunning()}
        if session.isRunning || output.isRecording{
            publish(.unavailable,"ネイティブ停止を確認できません。安全のため再起動してください。")
        }else{publish(.unavailable,"録画完了通知なし。停止状態を確認しました。再準備できます。")}
    }
    func reprepare(){queue.async{
        guard self.state == .unavailable,self.foreground else{return}
        if self.needsReprepare, self.active != nil {
            guard !self.session.isRunning,!self.output.isRecording else{self.publish(.unavailable,"停止状態不明。アプリを再起動してください。");return}
            // Retire the entire output, not only its URL. Late delegate
            // callbacks from the retired instance cannot touch a new take.
            let old=self.output,new=AVCaptureMovieFileOutput()
            self.session.beginConfiguration();if self.session.outputs.contains(where:{$0 === old}){self.session.removeOutput(old)}
            guard self.session.canAddOutput(new) else{
                self.session.commitConfiguration()
                self.publish(.unavailable,"録画出力を再準備できません。アプリを再起動してください。");return
            }
            self.session.addOutput(new);self.session.commitConfiguration();self.output=new
            let partial=self.active.map{$0.deletingLastPathComponent()}.flatMap(Self.entry)
            self.active=nil;self.generation=nil;self.pendingStop=false;self.snapshots=[];self.snapshotClock.reset()
            DispatchQueue.main.async{self.latest=partial;self.diagnostics=nil}
            self.refresh()
        }
        self.needsReprepare=false
        if self.device==nil && AVCaptureDevice.authorizationStatus(for:.video) == .authorized{self.configure()}
        else{self.resume()}
    }}
    func setForeground(_ active:Bool){queue.async{
        self.foreground=active
        if !active{
            self.stopOnQueue()
            if self.active==nil && self.session.isRunning{self.session.stopRunning()}
            if self.state == .ready{self.publish(.unavailable,"カメラ待機中")}
        }else{
            self.refresh()
            if self.device==nil && AVCaptureDevice.authorizationStatus(for:.video) == .authorized{self.configure()}else{self.resume()}
        }
    }}
    private func resume(){
        guard foreground,active==nil,!needsReprepare,state != .diagnosing else{return}
        if let i=index{select(i)}
    }
    private func interrupt(_ reason:String){
        if state == .starting || state == .recording{timedOut=true;requestStop(cancel:state == .starting,reason:reason+"・安全停止中")}
        else if state != .stopping && state != .diagnosing{publish(.unavailable,reason)}
    }
    func fileOutput(_ output:AVCaptureFileOutput,didStartRecordingTo fileURL:URL,from connections:[AVCaptureConnection]){
        queue.async{
            guard self.matches(fileURL,output),let g=self.generation,!self.started,
                  self.state == .starting || self.state == .stopping else{return}
            self.started=true
            if let d=self.device{self.snapshots.append(SettingSnapshot(d,stage:"didStartRecording",elapsedSeconds:self.snapshotClock.sample(at:ProcessInfo.processInfo.systemUptime)))}
            if self.pendingStop || !self.foreground {
                if self.state == .starting{self.requestStop(cancel:true,reason:"開始取消中")}else{self.issueStopIfRecording()}
                return
            }
            try? Self.marker(fileURL.deletingLastPathComponent(),generation:g,state:"recording")
            self.publish(.recording,"録画中（実FPSは保存後に診断）")
            self.schedule(.recording,id:g,after:Self.durationWait)
            let t=DispatchSource.makeTimerSource(queue:self.queue);t.schedule(deadline:.now()+1,repeating:.seconds(1))
            t.setEventHandler{[weak self] in guard let self,self.state == .recording,self.generation==g,let d=self.device,self.snapshots.count<64 else{return};self.snapshots.append(SettingSnapshot(d,stage:"duringRecording",elapsedSeconds:self.snapshotClock.sample(at:ProcessInfo.processInfo.systemUptime)))}
            self.timer=t;t.resume()
        }
    }
    func fileOutput(_ output:AVCaptureFileOutput,didFinishRecordingTo url:URL,from connections:[AVCaptureConnection],error:Error?){
        queue.async{
            guard self.active==url,self.matches(url,output),let g=self.generation else{return}
            self.timer?.cancel();self.timer=nil
            if let d=self.device{self.snapshots.append(SettingSnapshot(d,stage:"didFinishRecording",elapsedSeconds:self.snapshotClock.sample(at:ProcessInfo.processInfo.systemUptime)))}
            let writerSuccess=error==nil || (((error as NSError?)?.userInfo[AVErrorRecordingSuccessfullyFinishedKey] as? Bool)==true)
            let finished=writerSuccess && self.started && !self.cancelled && !self.timedOut
            let warning=error?.localizedDescription,settings=self.snapshots,dir=url.deletingLastPathComponent()
            try? Self.marker(dir,generation:g,state:"finalizing")
            self.active=nil;self.generation=nil;self.snapshots=[];self.snapshotClock.reset();self.pendingStop=false
            self.publish(.diagnosing,"元MOVを確認中。診断を作成しています。")
            if !self.foreground,self.session.isRunning{self.session.stopRunning()}
            self.inspectQueue.async{
                let hasMovie=Self.entry(dir) != nil
                var report=MovieDiagnostics(recordingFinishedSuccessfully:finished && hasMovie,recordingWarning:warning,settings:settings)
                if hasMovie{report=MovieInspection.inspect(url,finished:finished,warning:warning,settings:settings)}
                else{report.status="元MOVがありません";report.error=warning ?? "録画結果なし"}
                report.captureID=dir.lastPathComponent;report.movieFilename=url.lastPathComponent;report.writerReportedSuccess=writerSuccess
                report.completionState=finished && hasMovie ? "complete":"cancelled_or_partial"
                var metaError:String?
                do{let e=JSONEncoder();e.outputFormatting=[.prettyPrinted,.sortedKeys];try e.encode(report).write(to:Self.metadataURL(dir),options:.atomic)}
                catch{metaError="診断JSON保存失敗。元MOVは削除していません"}
                do {
                    let markerState=finished && hasMovie ? ((metaError==nil && report.sourcePTSComplete && report.averageFPS != nil) ? "complete":"complete_diagnostic_unknown"):"cancelled_or_partial"
                    try Self.marker(dir,generation:g,state:markerState,reason:metaError ?? warning)
                }catch{metaError="録画状態の記録失敗。元MOVは削除していません"}
                let entry=Self.entry(dir),finalReport=report,finalError=metaError
                self.queue.async{
                    DispatchQueue.main.async{self.latest=entry;self.diagnostics=finalReport};self.refresh()
                    if self.foreground && !self.needsReprepare && !self.session.isRunning{self.session.startRunning()}
                    let msg=finalError ?? (!hasMovie ? "元MOVがありません" : (!finished ? "録画が正常終了していない可能性。元MOVはそのまま保持" : "元MOVを保存しました"))
                    self.publish(self.foreground && !self.needsReprepare && self.exact240() && self.session.isRunning ? .ready:.unavailable,msg)
                }
            }
        }
    }
}
