import Foundation
import AVFoundation
import CryptoKit

struct RawTime: Codable {
    let value: Int64, timescale: Int32, epoch: Int64, flags: UInt32
    init(_ t: CMTime) { value=t.value; timescale=t.timescale; epoch=t.epoch; flags=UInt32(t.flags.rawValue) }
}
// Camera-queue only. Raw system uptime is held in-memory solely to derive
// event-to-event elapsed time; neither the origin nor raw samples are Codable.
// Once an invalid/reversed clock is observed, this generation stays unknown.
struct SettingsElapsedClock {
    private var origin: Double?
    private var lastElapsed: Double?
    mutating func reset() { origin=nil;lastElapsed=nil }
    mutating func begin(at now: Double) -> Double? {
        reset()
        guard now.isFinite,now>=0 else{return nil}
        origin=now;lastElapsed=0
        return 0
    }
    mutating func sample(at now: Double) -> Double? {
        guard let origin,let lastElapsed,now.isFinite,now>=origin else{reset();return nil}
        let elapsed=now-origin
        guard elapsed.isFinite,elapsed>=lastElapsed else{reset();return nil}
        self.lastElapsed=elapsed
        return elapsed
    }
}
struct SettingSnapshot: Codable {
    let stage: String
    let elapsedSeconds: Double? // seconds since beforeRecordingRequest in this take; nil = unknown; NOT movie PTS
    let width: Int32, height: Int32, mediaSubtype: UInt32
    let configuredMinDuration: RawTime, configuredMaxDuration: RawTime, exposureDuration: RawTime
    let iso: Float, exposureMode: Int
    let thermalState:Int, lowPowerMode:Bool
    let readbackExactly240: Bool
    init(_ d: AVCaptureDevice, stage: String, elapsedSeconds: Double?) {
        self.stage=stage; self.elapsedSeconds=elapsedSeconds
        let size=CMVideoFormatDescriptionGetDimensions(d.activeFormat.formatDescription)
        width=size.width; height=size.height
        mediaSubtype=CMFormatDescriptionGetMediaSubType(d.activeFormat.formatDescription)
        configuredMinDuration=RawTime(d.activeVideoMinFrameDuration)
        configuredMaxDuration=RawTime(d.activeVideoMaxFrameDuration)
        exposureDuration=RawTime(d.exposureDuration); iso=d.iso; exposureMode=d.exposureMode.rawValue
        let target=CMTime(value:1,timescale:240)
        thermalState=ProcessInfo.processInfo.thermalState.rawValue;lowPowerMode=ProcessInfo.processInfo.isLowPowerModeEnabled
        readbackExactly240=CMTimeCompare(d.activeVideoMinFrameDuration,target)==0 && CMTimeCompare(d.activeVideoMaxFrameDuration,target)==0
    }
}
struct FirstWindow: Codable {
    let firstIndex: Int, anchorIndex: Int, lastIncludedIndex: Int, excludedBoundaryIndex: Int
    let requestedStartRelativeTick: Int64, requestedEndRelativeTick: Int64
    let firstRelativeTick: Int64, lastIncludedRelativeTick: Int64, excludedBoundaryRelativeTick: Int64
}
struct MovieDiagnostics: Codable {
    var schema="tamamiru.capture-test.v2"
    var scopes="Native MOV inspection only. No impact, empty-surface, READY, or save authorization. Settings snapshots use take-relative elapsed seconds from beforeRecordingRequest; missing elapsedSeconds is unknown. Source PTS uses movie clock."
    var status="未計測"
    var error: String?
    var recordingFinishedSuccessfully: Bool
    var recordingWarning: String?
    var writerReportedSuccess:Bool?
    var completionState="unknown"
    var captureID: String?, movieFilename: String?
    var movieSHA256: String?
    var movieBytes: Int64?
    var settings: [SettingSnapshot]
    var requestedFPS=240
    var trackNominalFPS: Double?
    var trackWidth: Double?, trackHeight: Double?
    var preferredTransform: [Double]?
    var storedSampleCount: Int?
    var sourcePTSComplete=false
    var observedSourcePTS: [RawTime]=[] // original reader order (may be decode order)
    var presentationOrder: [Int]=[] // indices into observedSourcePTS, never reconstructed
    var relativeTimescale=600000
    var exactRelativeTicks: [Int64]=[]
    var gapHistogram: [String:Int]=[:]
    var averageFPS: Double?
    var badGaps: Int?, gapsAtOrAbove4750Ticks: Int?, longestRun: Int?, validWindows: Int?
    var firstWindow: FirstWindow?
    var ptsDigestSHA256: String?
    var captureHardwareDropCount: Int?=nil // MovieFileOutput has no per-frame drop callback
    var note="間隔異常はMOVに残ったPTSから診断。ハードウェアで破棄された実フレーム数は不明。60コマ区間はミートの証明ではない。"
}
// Validate every object boundary before typed decode. Never export source JSON URL.
enum DiagnosticExport {
    static let schema="tamamiru.capture-test.v2"
    private static let rawKeys:Set<String> = ["value","timescale","epoch","flags"]
    private static let snapshotKeys:Set<String> = ["stage","elapsedSeconds","width","height","mediaSubtype","configuredMinDuration","configuredMaxDuration","exposureDuration","iso","exposureMode","thermalState","lowPowerMode","readbackExactly240"]
    private static let windowKeys:Set<String> = ["firstIndex","anchorIndex","lastIncludedIndex","excludedBoundaryIndex","requestedStartRelativeTick","requestedEndRelativeTick","firstRelativeTick","lastIncludedRelativeTick","excludedBoundaryRelativeTick"]
    private static let rootKeys:Set<String> = ["schema","scopes","status","error","recordingFinishedSuccessfully","recordingWarning","writerReportedSuccess","completionState","captureID","movieFilename","movieSHA256","movieBytes","settings","requestedFPS","trackNominalFPS","trackWidth","trackHeight","preferredTransform","storedSampleCount","sourcePTSComplete","observedSourcePTS","presentationOrder","relativeTimescale","exactRelativeTicks","gapHistogram","averageFPS","badGaps","gapsAtOrAbove4750Ticks","longestRun","validWindows","firstWindow","ptsDigestSHA256","captureHardwareDropCount","note"]
    private static let stages:Set<String> = ["beforeRecordingRequest","didStartRecording","duringRecording","didFinishRecording"]
    private static let statuses:Set<String> = ["未計測","元PTS診断不能","元MOVがありません","実240fpsの60コマ連続区間なし","60コマ区間あり・間隔異常あり","60コマ区間あり"]
    static func boundedData(_ url:URL,limit:Int)->Data?{
        guard let v=try? url.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey]),
              v.isRegularFile==true,v.isSymbolicLink==false,let f=try? FileHandle(forReadingFrom:url) else{return nil}
        defer{try? f.close()}
        var data=Data()
        do{
            while let chunk=try f.read(upToCount:min(65536,limit+1-data.count)),!chunk.isEmpty{
                data.append(chunk)
                guard data.count<=limit else{return nil}
            }
            return data
        }catch{return nil}
    }
    private static func object(_ value:Any?,keys:Set<String>)->[String:Any]?{
        guard let d=value as? [String:Any],Set(d.keys).isSubset(of:keys) else{return nil}
        return d
    }
    private static func raw(_ v:Any?)->Bool{
        guard let x=object(v,keys:rawKeys),Set(x.keys)==rawKeys else{return false}
        return x.values.allSatisfy{$0 is NSNumber}
    }
    private static func scalarArray(_ v:Any?,limit:Int)->Bool {
        guard let a=v as? [Any],a.count<=limit else{return false}
        return a.allSatisfy{$0 is NSNumber}
    }
    private static func digest(_ s:String?)->Bool {
        guard let s else{return true}
        return s.count==64 && s.utf8.allSatisfy{(48...57).contains($0)||(97...102).contains($0)}
    }
    static func validated(_ bytes:Data,generation:String,movieName:String,markerState:String)->MovieDiagnostics?{
        guard UUID(uuidString:generation) != nil,
              let parsed=try? JSONSerialization.jsonObject(with:bytes),
              let root=object(parsed,keys:rootKeys),root["schema"] as? String==schema,
              let ss=root["settings"] as? [Any],ss.count>=2,ss.count<=66,let pts=root["observedSourcePTS"] as? [Any],pts.count<=8192,
              pts.allSatisfy({raw($0)}),
              scalarArray(root["presentationOrder"],limit:8192),scalarArray(root["exactRelativeTicks"],limit:8192),
              let hist=root["gapHistogram"] as? [String:Any],hist.count<=8192,
              hist.allSatisfy({k,v in Int64(k).map{String($0)==k}==true && v is NSNumber}) else{return nil}
        if let t=root["preferredTransform"],!(t is NSNull),!scalarArray(t,limit:6){return nil}
        if let w=root["firstWindow"],!(w is NSNull){
            guard let window=object(w,keys:windowKeys),Set(window.keys)==windowKeys,window.values.allSatisfy({$0 is NSNumber}) else{return nil}
        }
        for item in ss{
            guard let a=object(item,keys:snapshotKeys),
                  raw(a["configuredMinDuration"]),raw(a["configuredMaxDuration"]),raw(a["exposureDuration"]) else{return nil}
        }
        guard var report=try? JSONDecoder().decode(MovieDiagnostics.self,from:bytes),
              report.schema==schema,report.captureID==generation,report.movieFilename==movieName,
              report.requestedFPS==240,report.relativeTimescale==600000,report.captureHardwareDropCount==nil,statuses.contains(report.status),
              digest(report.movieSHA256),digest(report.ptsDigestSHA256) else{return nil}
        let defaults=MovieDiagnostics(recordingFinishedSuccessfully:false,settings:[])
        guard report.scopes==defaults.scopes,report.note==defaults.note else{return nil}
        // Reject unverified export metadata; preserve originals.
        if let fps=report.averageFPS,(!fps.isFinite || fps<=0){return nil}
        if let nominal=report.trackNominalFPS,(!nominal.isFinite || nominal<0){return nil}
        guard report.settings.count>=2,report.settings.first?.stage=="beforeRecordingRequest",
              report.settings.last?.stage=="didFinishRecording" else{return nil}
        var previous:Double?;var unknown=false;var didStart=false
        for (i,s) in report.settings.enumerated(){
            guard stages.contains(s.stage) else{return nil}
            switch s.stage {
            case "beforeRecordingRequest":guard i==0 else{return nil}
            case "didStartRecording":guard i>0,i<report.settings.count-1,!didStart else{return nil};didStart=true
            case "duringRecording":guard didStart,i>0,i<report.settings.count-1 else{return nil}
            case "didFinishRecording":guard i==report.settings.count-1 else{return nil}
            default:return nil
            }
            if let value=s.elapsedSeconds{
                guard !unknown,value.isFinite,value>=0,value<=120,(i != 0 || value==0),previous.map({value >= $0}) ?? true else{return nil}
                previous=value
            }else{unknown=true}
        }
        if report.recordingFinishedSuccessfully && !didStart{return nil}
        switch markerState{
        case "complete":
            guard report.completionState=="complete",report.recordingFinishedSuccessfully,report.sourcePTSComplete,report.averageFPS != nil else{return nil}
        case "complete_diagnostic_unknown":
            guard report.completionState=="complete",report.recordingFinishedSuccessfully else{return nil}
        case "cancelled_or_partial":
            guard report.completionState=="cancelled_or_partial",!report.recordingFinishedSuccessfully else{return nil}
        default:return nil
        }
        // User-editable/OS error text is not authenticated. Keep details local.
        if report.error != nil{report.error="診断エラーあり（端末内原本参照）"}
        if report.recordingWarning != nil{report.recordingWarning="録画警告あり（端末内原本参照）"}
        return report
    }
    static func matchesMovie(_ report:MovieDiagnostics,_ movie:URL)->Bool{
        guard let expected=report.movieSHA256,let size=report.movieBytes,size>0,
              let v=try? movie.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey]),
              v.isRegularFile==true,v.isSymbolicLink==false,let f=try? FileHandle(forReadingFrom:movie) else{return false}
        defer{try? f.close()}
        do{
            var hash=SHA256(),count:Int64=0
            while let bytes=try f.read(upToCount:1024*1024),!bytes.isEmpty{
                let (next,overflow)=count.addingReportingOverflow(Int64(bytes.count))
                guard !overflow,next<=size else{return false}
                count=next;hash.update(data:bytes)
            }
            return count==size && hash.finalize().map{String(format:"%02x",$0)}.joined()==expected
        }catch{return false}
    }
    static func shareCopy(_ report:MovieDiagnostics,name:String)->URL?{
        let dir=FileManager.default.temporaryDirectory.appendingPathComponent("capture-share-"+UUID().uuidString,isDirectory:true)
        do{
            try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false)
            let url=dir.appendingPathComponent(name)
            let encoder=JSONEncoder();encoder.outputFormatting=[.prettyPrinted,.sortedKeys]
            try encoder.encode(report).write(to:url,options:.withoutOverwriting)
            return url
        }catch{return nil}
    }
}
enum MovieInspection {
    static let maxSamples=8192
    static func inspect(_ url: URL, finished: Bool, warning: String?, settings: [SettingSnapshot]) -> MovieDiagnostics {
        var d=MovieDiagnostics(recordingFinishedSuccessfully:finished,recordingWarning:warning,settings:settings)
        do {
            let attrs=try FileManager.default.attributesOfItem(atPath:url.path)
            d.movieBytes=(attrs[.size] as? NSNumber)?.int64Value
            let handle=try FileHandle(forReadingFrom:url)
            defer { try? handle.close() }
            var hash=SHA256()
            while let bytes=try handle.read(upToCount:1024*1024), !bytes.isEmpty { hash.update(data:bytes) }
            d.movieSHA256=hash.finalize().map { String(format:"%02x",$0) }.joined()
        } catch { d.error="MOVハッシュ取得失敗: "+error.localizedDescription }
        func fail(_ message:String) -> MovieDiagnostics {
            var x=d; x.status="元PTS診断不能"; x.error=[d.error,message].compactMap{$0}.joined(separator:" / ");return x
        }
        let asset=AVURLAsset(url:url)
        guard let track=asset.tracks(withMediaType:.video).first else { return fail("動画トラックなし") }
        guard asset.tracks(withMediaType:.video).count==1 else { return fail("複数動画トラック") }
        let fps=Double(track.nominalFrameRate)
        if fps.isFinite { d.trackNominalFPS=fps }
        let size=track.naturalSize
        if size.width.isFinite && size.height.isFinite { d.trackWidth=Double(size.width);d.trackHeight=Double(size.height) }
        let tr=track.preferredTransform
        let transform=[tr.a,tr.b,tr.c,tr.d,tr.tx,tr.ty].map{Double($0)}
        if transform.allSatisfy({$0.isFinite}) { d.preferredTransform=transform }
        guard let reader=try? AVAssetReader(asset:asset) else { return fail("MOVリーダーを作成できません") }
        let output=AVAssetReaderTrackOutput(track:track,outputSettings:nil)
        output.alwaysCopiesSampleData=false
        guard reader.canAdd(output) else { return fail("MOVサンプル取得不可") }
        reader.add(output)
        guard reader.startReading() else { return fail("MOVの読み出しを開始できません") }
        defer { if reader.status == .reading { reader.cancelReading() } }
        var times:[CMTime]=[]
        while let sample=output.copyNextSampleBuffer() {
            let n=CMSampleBufferGetNumSamples(sample)
            guard n>0, n<=maxSamples-times.count else { return fail("サンプル上限8192超または不正。途中結果で合格判定しません") }
            for i in 0..<n {
                var info=CMSampleTimingInfo.invalid
                let status=CMSampleBufferGetSampleTimingInfo(sample,at:i,timingInfoOut:&info)
                guard status==0 else { return fail("サンプル時刻の読み取り失敗") }
                let pts=info.presentationTimeStamp
                times.append(pts);d.observedSourcePTS.append(RawTime(pts))
            }
        }
        guard reader.status == .completed else { return fail("MOV読み出し未完了") }
        d.storedSampleCount=times.count;d.sourcePTSComplete=true
        guard times.count>=2,times.allSatisfy({$0.isNumeric && !$0.flags.contains(.hasBeenRounded)}) else { return fail("元PTSが不正または不足") }
        let order=times.indices.sorted { CMTimeCompare(times[$0],times[$1])<0 }
        d.presentationOrder=order
        let first=times[order[0]]
        guard times.allSatisfy({$0.epoch==first.epoch}) else { return fail("PTS epochが混在") }
        var ticks:[Int64]=[]
        for i in order {
            let rel=CMTimeSubtract(times[i],first)
            let exact=CMTimeConvertScale(rel,timescale:600000,method:.roundHalfAwayFromZero)
            guard rel.isNumeric, exact.isNumeric, CMTimeCompare(rel,exact)==0,
                  !rel.flags.contains(.hasBeenRounded), !exact.flags.contains(.hasBeenRounded) else { return fail("元時刻を丸めず換算できません") }
            ticks.append(exact.value)
        }
        var m=TM44CadenceMetrics()
        let ok=ticks.withUnsafeBufferPointer { tm44_cadence_metrics($0.baseAddress,Int32($0.count),&m) }
        guard ok==1 else { return fail("元PTSの重複/非単調/範囲外") }
        d.exactRelativeTicks=ticks
        d.averageFPS=m.fps; d.badGaps=Int(m.bad_gaps);d.gapsAtOrAbove4750Ticks=Int(m.large_gaps)
        d.longestRun=Int(m.longest);d.validWindows=Int(m.valid_windows)
        for i in 1..<ticks.count { d.gapHistogram[String(ticks[i]-ticks[i-1]),default:0]+=1 }
        var digest=SHA256()
        for t in ticks { var be=t.bigEndian; withUnsafeBytes(of:&be) { digest.update(bufferPointer:$0) } }
        d.ptsDigestSHA256=digest.finalize().map { String(format:"%02x",$0) }.joined()
        var w=TMCaptureWindow()
        if ticks.withUnsafeBufferPointer({tm_capture_first_window($0.baseAddress,Int32($0.count),&w)})==1 {
            d.firstWindow=FirstWindow(firstIndex:Int(w.first),anchorIndex:Int(w.anchor),lastIncludedIndex:Int(w.last),excludedBoundaryIndex:Int(w.end_boundary),requestedStartRelativeTick:w.requested_start,requestedEndRelativeTick:w.requested_end,firstRelativeTick:ticks[Int(w.first)],lastIncludedRelativeTick:ticks[Int(w.last)],excludedBoundaryRelativeTick:ticks[Int(w.end_boundary)])
        }
        d.status=m.valid_windows==0 ? "実240fpsの60コマ連続区間なし" : (m.bad_gaps>0 ? "60コマ区間あり・間隔異常あり" : "60コマ区間あり")
        return d
    }
}
