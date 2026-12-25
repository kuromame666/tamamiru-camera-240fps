import AVFoundation
import Foundation
import Combine
import Darwin

enum CapturePhase: Equatable { case checking,ready,unavailable,starting,recording,stopping,diagnosing }
struct CameraFormatOption: Identifiable { let id:Int;let label:String }
struct SavedCapture: Identifiable {
    let directory:URL, movie:URL
    let diagnosticAvailable:Bool
    let completionLabel:String
    let created:Date?
    let bytes:Int64
    let stamp:CaptureFileStamp
    let directoryStamp:CaptureFileStamp
    let associatedFiles:[String:CaptureFileStamp]?
    let projected30Bytes:Int64?
    let projectionFormat:CaptureProjectionFormat?
    var id:URL {directory}

}
struct CaptureShare: Identifiable {
    let id:UUID
    let urls:[URL]
    let notice:String
}
struct CaptureFileStamp:Equatable,Codable {
    let device:UInt64,inode:UInt64,bytes:Int64
    let modifiedSeconds:Int64,modifiedNanos:Int64,changedSeconds:Int64,changedNanos:Int64
    static func fromStat(_ st:stat,directory:Bool=false)->CaptureFileStamp?{
        let kind=st.st_mode & mode_t(S_IFMT)
        guard kind==mode_t(directory ? S_IFDIR:S_IFREG),st.st_size>=0 else{return nil}
        return CaptureFileStamp(device:UInt64(truncatingIfNeeded:st.st_dev),inode:UInt64(truncatingIfNeeded:st.st_ino),bytes:Int64(st.st_size),
                                modifiedSeconds:Int64(st.st_mtimespec.tv_sec),modifiedNanos:Int64(st.st_mtimespec.tv_nsec),
                                changedSeconds:Int64(st.st_ctimespec.tv_sec),changedNanos:Int64(st.st_ctimespec.tv_nsec))
    }
    func sameObject(_ other:CaptureFileStamp)->Bool{device==other.device && inode==other.inode}
    static func read(_ u:URL,directory:Bool=false)->CaptureFileStamp?{
        var st=stat()
        guard u.path.withCString({Darwin.lstat($0,&st)})==0 else{return nil}
        return fromStat(st,directory:directory)
    }
}
private struct CaptureDeletionIntent:Codable,Equatable {
    let captureID:String
    let directory:CaptureFileStamp
    let files:[String:CaptureFileStamp]
}
struct PendingCaptureDeletion:Identifiable {
    let directory:URL
    let stamp:CaptureFileStamp
    var id:URL{directory}
}
struct CaptureProjectionFormat:Equatable {
    let width:Int32,height:Int32,mediaSubtype:UInt32
}
struct CapturePlayback:Identifiable {
    let id:UUID
    let movie:URL
}
final class CaptureController:NSObject,ObservableObject,AVCaptureFileOutputRecordingDelegate {
    let session=AVCaptureSession()
    @Published private(set) var phase:CapturePhase = .checking
    @Published private(set) var recordingStartedUptime:TimeInterval?
    @Published private(set) var message="カメラを確認中"
    @Published private(set) var options:[CameraFormatOption]=[]
    @Published private(set) var selection:Int?
    @Published private(set) var latest:SavedCapture?
    @Published private(set) var saved:[SavedCapture]=[]
    @Published private(set) var pendingDeletions:[PendingCaptureDeletion]=[]
    @Published private(set) var galleryScanError:String?
    @Published private(set) var galleryActive=false
    private var galleryLease:UUID? // camera queue only; covers playback/share until dismissed

    @Published private(set) var diagnostics:MovieDiagnostics?
    @Published private(set) var availableBytes:Int64?
    @Published private(set) var storedBytes:Int64?
    // Conservative advisory floor until real device recording rates are measured.
    // Does not claim that available space guarantees a successful recording.
    private static let nominal30Bytes:Int64=512*1024*1024
    private static let safetyBytes:Int64=128*1024*1024
    @Published private(set) var requiredBytes:Int64=640*1024*1024
    @Published private(set) var capacityEvidenceCount=0
    private var requiredSpace:Int64=640*1024*1024 // camera queue
    private var capacityHistory:[SavedCapture]=[] // sorted descending on camera queue
    private var entryCache:[URL:SavedCapture]=[:] // camera queue, list metadata only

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
        let recordingOrigin:TimeInterval? = p == .recording ? ProcessInfo.processInfo.systemUptime:nil
        DispatchQueue.main.async{self.recordingStartedUptime=recordingOrigin;self.phase=p;self.message=text;self.uiGeneration=token;self.canReprepare=offer}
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
        guard let e=FileManager.default.enumerator(at:root,includingPropertiesForKeys:[.isRegularFileKey,.isDirectoryKey,.isSymbolicLinkKey,.fileSizeKey],options:[],errorHandler:{_,_ in failed=true;return false}) else{return nil}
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
    private static func canonicalID(_ name:String)->String?{
        guard let id=UUID(uuidString:name),id.uuidString==name else{return nil}
        return id.uuidString
    }
    private static func projectionFormat(_ report:MovieDiagnostics?)->CaptureProjectionFormat?{
        guard let report,let first=report.settings.first,first.width>0,first.height>0,
              report.settings.allSatisfy({$0.readbackExactly240 && $0.width==first.width && $0.height==first.height && $0.mediaSubtype==first.mediaSubtype}) else{return nil}
        return CaptureProjectionFormat(width:first.width,height:first.height,mediaSubtype:first.mediaSubtype)
    }
    private static func projected30(_ report:MovieDiagnostics?,bytes:Int64)->Int64?{
        guard bytes>0,let report,report.recordingFinishedSuccessfully,report.sourcePTSComplete,
              let first=report.exactRelativeTicks.first,let last=report.exactRelativeTicks.last,
              first==0,last>=600000,last<=72000000 else{return nil}
        let seconds=Double(last)/600000
        let estimate=Double(bytes)*30/seconds*1.5
        guard estimate.isFinite,estimate>0,estimate<Double(Int64.max-safetyBytes) else{return nil}
        return Int64(estimate.rounded(.up))
    }
    private static func entry(_ d:URL,cached:SavedCapture?=nil)->SavedCapture?{
        let movie=movieURL(d)
        guard let id=canonicalID(d.lastPathComponent),let directoryStamp=CaptureFileStamp.read(d,directory:true),
              let stamp=CaptureFileStamp.read(movie),stamp.bytes>0 else{return nil}
        let associated=packageFiles(d,id:id,requireMovie:true)
        if let cached,let associated,cached.directory==d,cached.directoryStamp==directoryStamp,
           cached.movie==movie,cached.stamp==stamp,cached.associatedFiles==associated{return cached}
        let marker=readMarker(d),report=validatedReport(d,marker:marker)
        let available=report?.movieSHA256 != nil && report?.movieBytes==stamp.bytes
        return SavedCapture(directory:d,movie:movie,diagnosticAvailable:available,completionLabel:label(marker,diagnosticAvailable:available),
                            created:(try? d.resourceValues(forKeys:[.creationDateKey]))?.creationDate,bytes:stamp.bytes,stamp:stamp,directoryStamp:directoryStamp,associatedFiles:associated,
                            projected30Bytes:available ? projected30(report,bytes:stamp.bytes):nil,
                            projectionFormat:available ? projectionFormat(report):nil)
    }
    private func galleryAllowed()->Bool{
        // Published phase is advisory. Recording/diagnosis/timeout ownership is decided on camera queue.
        return foreground && [.ready,.unavailable].contains(state) && active==nil && !output.isRecording && galleryLease==nil
    }
    private func currentEntry(_ capture:SavedCapture)->SavedCapture?{
        guard let root=try? Self.root(),CaptureFileStamp.read(root,directory:true) != nil,
              capture.directory.deletingLastPathComponent().standardizedFileURL.path==root.standardizedFileURL.path,
              let fresh=Self.entry(capture.directory),fresh.movie==capture.movie,fresh.stamp==capture.stamp,fresh.directoryStamp==capture.directoryStamp,
              fresh.associatedFiles==capture.associatedFiles else{return nil}
        return fresh
    }
    private func claimGallery()->UUID{
        let id=UUID();galleryLease=id
        DispatchQueue.main.async{self.galleryActive=true}
        return id
    }
    private func releaseGallery(_ id:UUID){
        guard galleryLease==id else{return}
        galleryLease=nil
        DispatchQueue.main.async{self.galleryActive=false}
        refresh()
    }
    func finishGallery(_ id:UUID){queue.async{self.releaseGallery(id)}}
    func preparePlayback(_ capture:SavedCapture,completion:@escaping (CapturePlayback?)->Void){
        queue.async{
            guard self.galleryAllowed(),let fresh=self.currentEntry(capture) else{
                DispatchQueue.main.async{completion(nil)};return
            }
            let id=self.claimGallery()
            DispatchQueue.main.async{completion(CapturePlayback(id:id,movie:fresh.movie))}
        }
    }
    func prepareShare(_ capture:SavedCapture,completion:@escaping (CaptureShare?)->Void){
        // List eligibility is advisory; read again at tap + pair with MOV hash.
        // UIKit receives a private typed copy, never mutable source JSON URL.
        queue.async{
            guard self.galleryAllowed(),let fresh=self.currentEntry(capture) else{
                DispatchQueue.main.async{completion(nil)};return
            }
            let id=self.claimGallery()
            self.inspectQueue.async{
                let d=fresh.directory,movie=Self.movieURL(d)
                guard CaptureFileStamp.read(movie)==fresh.stamp else{
                    self.queue.async{self.releaseGallery(id);DispatchQueue.main.async{completion(nil)}};return
                }
                var result=CaptureShare(id:id,urls:[movie],notice:"診断は安全に確認できないため除外し、元MOVのみ共有します。")
                if let marker=Self.readMarker(d),let report=Self.validatedReport(d,marker:marker),
                   DiagnosticExport.matchesMovie(report,movie),
                   let current=Self.readMarker(d),current.generation==marker.generation,current.state==marker.state,
                   CaptureFileStamp.read(movie)==fresh.stamp,
                   Self.packageFiles(d,id:d.lastPathComponent,requireMovie:true)==fresh.associatedFiles,
                   let copy=DiagnosticExport.shareCopy(report,name:Self.metadataURL(d).lastPathComponent){
                    result=CaptureShare(id:id,urls:[movie,copy],notice:"元MOVと形式・照合が一致した診断を共有します。計測内容の再解析・真正性確認はしていません。警告・エラーの詳細は端末内原本に残します。")
                }
                guard CaptureFileStamp.read(movie)==fresh.stamp,CaptureFileStamp.read(d,directory:true)==fresh.directoryStamp else{
                    self.queue.async{self.releaseGallery(id);DispatchQueue.main.async{completion(nil)}};return
                }
                let final=result
                DispatchQueue.main.async{completion(final)}
            }
        }
    }
    private static let deletionPrefix=".delete-"
    private static func deletionRoot()throws->URL{
        var d=try FileManager.default.url(for:.applicationSupportDirectory,in:.userDomainMask,appropriateFor:nil,create:true).appendingPathComponent("CaptureDeletionPending",isDirectory:true)
        try FileManager.default.createDirectory(at:d,withIntermediateDirectories:true)
        guard CaptureFileStamp.read(d,directory:true) != nil else{throw CocoaError(.fileWriteInvalidFileName)}
        var values=URLResourceValues();values.isExcludedFromBackup=true;try d.setResourceValues(values)
        return d
    }
    private static func intentName(_ id:String)->String{"intent-"+id+".json"}
    private static func intentURL(_ root:URL,_ id:String)->URL{root.appendingPathComponent(intentName(id))}
    private static func readIntent(_ root:URL,_ id:String)->CaptureDeletionIntent?{
        guard canonicalID(id) != nil,let data=DiagnosticExport.boundedData(intentURL(root,id),limit:16384),
              let intent=try? JSONDecoder().decode(CaptureDeletionIntent.self,from:data),
              intent.captureID==id else{return nil}
        let names:Set<String>=["capture-"+id+".mov","capture-"+id+"-diagnostic.json","recording-state.json"]
        guard Set(intent.files.keys).isSubset(of:names),(intent.files["capture-"+id+".mov"]?.bytes ?? 0)>0 else{return nil}
        return intent
    }
    private static func persistIntent(_ intent:CaptureDeletionIntent,root:URL)->Bool{
        let pending=root.appendingPathComponent(deletionPrefix+intent.captureID,isDirectory:true)
        var info=stat()
        guard pending.path.withCString({Darwin.lstat($0,&info)}) != 0,errno==ENOENT else{return false}
        if let existing=readIntent(root,intent.captureID){
            if existing==intent{return true}
            // No pending package exists. A fresh explicit confirmation can replace
            // our own stale intent from a failed move, not an in-flight package.
            do{try JSONEncoder().encode(intent).write(to:intentURL(root,intent.captureID),options:.atomic)
                return readIntent(root,intent.captureID)==intent
            }catch{return false}
        }
        do{
            try JSONEncoder().encode(intent).write(to:intentURL(root,intent.captureID),options:.withoutOverwriting)
            return readIntent(root,intent.captureID)==intent
        }catch{return false}
    }
    private static func moveToPending(root:URL,pending:URL,id:String,sourceRootStamp:CaptureFileStamp,pendingRootStamp:CaptureFileStamp,expected:CaptureFileStamp)->Bool{
        guard canonicalID(id) != nil,sourceRootStamp.device==pendingRootStamp.device else{return false}
        let sourceFD=root.path.withCString{Darwin.open($0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
        guard sourceFD>=0 else{return false}
        defer{_ = Darwin.close(sourceFD)}
        let destinationFD=pending.path.withCString{Darwin.open($0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
        guard destinationFD>=0 else{return false}
        defer{_ = Darwin.close(destinationFD)}
        guard let original=fdStamp(sourceFD,directory:true),original.sameObject(sourceRootStamp),
              let dest=fdStamp(destinationFD,directory:true),dest.sameObject(pendingRootStamp),
              relativeStamp(sourceFD,name:id,directory:true)==expected else{return false}
        let destName=deletionPrefix+id
        // Exclusive FD-relative rename; never fallback to recursive copy/delete.
        // The next step verifies the moved directory and all originally approved files.
        return id.withCString{from in destName.withCString{to in Darwin.renameatx_np(sourceFD,from,destinationFD,to,UInt32(RENAME_EXCL))}}==0
    }
    // Only our three regular files are eligible. Never recursively delete an unknown or linked item.
    private static func packageFiles(_ d:URL,id:String,requireMovie:Bool)->[String:CaptureFileStamp]?{
        guard canonicalID(id) != nil,CaptureFileStamp.read(d,directory:true) != nil,
              let children=try? FileManager.default.contentsOfDirectory(at:d,includingPropertiesForKeys:nil,options:[]) else{return nil}
        let movie="capture-"+id+".mov"
        let permitted:Set<String>=[movie,"capture-"+id+"-diagnostic.json","recording-state.json"]
        var files=[String:CaptureFileStamp]()
        for child in children{
            let name=child.lastPathComponent
            guard permitted.contains(name),let stamp=CaptureFileStamp.read(child) else{return nil}
            files[name]=stamp
        }
        guard !requireMovie || (files[movie]?.bytes ?? 0)>0 else{return nil}
        return files
    }
    // Descriptor-relative deletion, never recursive. Files.app can modify Documents
    // independently of our queue. Pin root and quarantine identities, preflight all
    // known children, then remove only those exact three basenames. A concurrent
    // unexpected child leaves the directory nonempty; report pending, do not remove it.
    private static func fdStamp(_ fd:Int32,directory:Bool)->CaptureFileStamp?{
        var st=stat()
        guard Darwin.fstat(fd,&st)==0 else{return nil}
        return CaptureFileStamp.fromStat(st,directory:directory)
    }
    private static func relativeStamp(_ fd:Int32,name:String,directory:Bool)->CaptureFileStamp?{
        var st=stat()
        let result=name.withCString{Darwin.fstatat(fd,$0,&st,AT_SYMLINK_NOFOLLOW)}
        guard result==0 else{return nil}
        return CaptureFileStamp.fromStat(st,directory:directory)
    }
    private static func removeKnownPackage(root:URL,directory:URL,id:String,expectedDirectory:CaptureFileStamp,expectedFiles:[String:CaptureFileStamp],expectedRoot:CaptureFileStamp)->Bool{
        guard canonicalID(id) != nil,directory.lastPathComponent==deletionPrefix+id,
              directory.deletingLastPathComponent().standardizedFileURL.path==root.standardizedFileURL.path else{return false}
        let name=directory.lastPathComponent
        let rootFD=root.path.withCString{Darwin.open($0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
        guard rootFD>=0 else{return false}
        defer{_ = Darwin.close(rootFD)}
        guard let rootStamp=fdStamp(rootFD,directory:true),rootStamp.sameObject(expectedRoot),
              let child=relativeStamp(rootFD,name:name,directory:true),child.sameObject(expectedDirectory) else{return false}
        let dirFD=name.withCString{Darwin.openat(rootFD,$0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
        guard dirFD>=0 else{return false}
        defer{_ = Darwin.close(dirFD)}
        guard let pinned=fdStamp(dirFD,directory:true),pinned.sameObject(expectedDirectory) else{return false}
        let movie="capture-"+id+".mov"
        // Remove the diagnostic and marker before the movie, and stop on the first
        // mismatch. A crash or interruption leaves a resumable pending directory.
        let ordered=["capture-"+id+"-diagnostic.json","recording-state.json",movie]
        guard Set(expectedFiles.keys).isSubset(of:Set(ordered)) else{return false}
        func stillPinned()->Bool{
            guard let live=relativeStamp(rootFD,name:name,directory:true),live.sameObject(pinned),
                  let currentRoot=CaptureFileStamp.read(root,directory:true),currentRoot.sameObject(rootStamp) else{return false}
            return true
        }
        // Validate the complete expected set before changing any file.
        for child in ordered{
            if let expected=expectedFiles[child]{
                guard relativeStamp(dirFD,name:child,directory:false)==expected else{return false}
            }else{
                var st=stat()
                guard child.withCString({Darwin.fstatat(dirFD,$0,&st,AT_SYMLINK_NOFOLLOW)}) != 0,errno==ENOENT else{return false}
            }
        }
        for child in ordered{
            guard let expected=expectedFiles[child] else{continue}
            guard stillPinned() else{return false}
            // Open nofollow/nonblocking so even a FIFO or symlink substituted by
            // another process cannot block us or be followed. No directory flag
            // in unlinkat means it cannot delete a substituted directory.
            let fileFD=child.withCString{Darwin.openat(dirFD,$0,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)}
            guard fileFD>=0 else{return false}
            let valid=fdStamp(fileFD,directory:false)==expected && relativeStamp(dirFD,name:child,directory:false)==expected
            guard valid else{_ = Darwin.close(fileFD);return false}
            let removed=child.withCString{Darwin.unlinkat(dirFD,$0,0)}
            _ = Darwin.close(fileFD)
            guard removed==0 else{return false}
        }
        guard stillPinned() else{return false}
        // AT_REMOVEDIR refuses a nonempty directory; never remove unknown children.
        guard name.withCString({Darwin.unlinkat(rootFD,$0,AT_REMOVEDIR)})==0 else{return false}
        // Intent belongs to the private root and contains no MOV; no recursive deletion.
        _ = intentName(id).withCString{Darwin.unlinkat(rootFD,$0,0)}
        return true
    }
    private static func pendingEntry(_ d:URL)->PendingCaptureDeletion?{
        guard d.lastPathComponent.hasPrefix(deletionPrefix),canonicalID(String(d.lastPathComponent.dropFirst(deletionPrefix.count))) != nil,
              let stamp=CaptureFileStamp.read(d,directory:true) else{return nil}
        return PendingCaptureDeletion(directory:d,stamp:stamp)
    }
    func deleteCapture(_ capture:SavedCapture,completion:@escaping (String)->Void){
        queue.async{
            guard self.galleryAllowed(),let fresh=self.currentEntry(capture),
                  let root=try? Self.root(),let privateRoot=try? Self.deletionRoot(),let id=Self.canonicalID(fresh.directory.lastPathComponent),
                  let rootStamp=CaptureFileStamp.read(root,directory:true),let pendingRootStamp=CaptureFileStamp.read(privateRoot,directory:true),
                  rootStamp.device==pendingRootStamp.device,
                  let files=Self.packageFiles(fresh.directory,id:id,requireMovie:true),files==fresh.associatedFiles,
                  files[fresh.movie.lastPathComponent]==fresh.stamp,CaptureFileStamp.read(fresh.movie)==fresh.stamp,
                  let package=CaptureFileStamp.read(fresh.directory,directory:true),package==fresh.directoryStamp else{
                DispatchQueue.main.async{completion("削除できません。録画・保存状態やファイルを確認し、一覧を更新してください。")};self.refresh();return
            }
            let intent=CaptureDeletionIntent(captureID:id,directory:package,files:files)
            let quarantine=privateRoot.appendingPathComponent(Self.deletionPrefix+id,isDirectory:true)
            guard Self.persistIntent(intent,root:privateRoot),
                  Self.moveToPending(root:root,pending:privateRoot,id:id,sourceRootStamp:rootStamp,pendingRootStamp:pendingRootStamp,expected:package) else{
                self.refresh();DispatchQueue.main.async{completion("削除を開始できません。元の動画は削除していません。")};return
            }
            guard let moved=CaptureFileStamp.read(quarantine,directory:true),moved.sameObject(package),
                  CaptureFileStamp.read(quarantine.appendingPathComponent(fresh.movie.lastPathComponent))==fresh.stamp,
                  Self.packageFiles(quarantine,id:id,requireMovie:true)==files,
                  Self.readIntent(privateRoot,id)==intent else{
                self.refresh();DispatchQueue.main.async{completion("削除を保留しました。確認したファイルと一致しないため削除しません。")};return
            }
            let removed=Self.removeKnownPackage(root:privateRoot,directory:quarantine,id:id,expectedDirectory:moved,expectedFiles:files,expectedRoot:pendingRootStamp)
            self.refresh()
            DispatchQueue.main.async{completion(removed ? "動画と付随する診断を削除しました。":"削除が途中です。削除待ち一覧から状態を確認できます。")}
        }
    }
    func retryDeletion(_ item:PendingCaptureDeletion,completion:@escaping (String)->Void){
        queue.async{
            guard self.galleryAllowed(),let root=try? Self.deletionRoot(),let rootStamp=CaptureFileStamp.read(root,directory:true),
                  item.directory.deletingLastPathComponent().standardizedFileURL.path==root.standardizedFileURL.path,
                  let fresh=Self.pendingEntry(item.directory),fresh.stamp==item.stamp else{
                self.refresh();DispatchQueue.main.async{completion("削除待ちの状態が変わりました。一覧を確認してください。")};return
            }
            let id=String(item.directory.lastPathComponent.dropFirst(Self.deletionPrefix.count))
            guard let intent=Self.readIntent(root,id),fresh.stamp.sameObject(intent.directory),
                  let files=Self.packageFiles(item.directory,id:id,requireMovie:false),
                  files.allSatisfy({intent.files[$0.key]==$0.value}) else{
                self.refresh();DispatchQueue.main.async{completion("削除確認時と異なるファイルがあります。安全のため削除しません。")};return
            }
            let removed=Self.removeKnownPackage(root:root,directory:item.directory,id:id,expectedDirectory:fresh.stamp,expectedFiles:files,expectedRoot:rootStamp)
            self.refresh();DispatchQueue.main.async{completion(removed ? "削除待ちのファイルを削除しました。":"削除が途中です。削除待ち一覧から状態を確認できます。")}
        }
    }
    func restorePending(_ item:PendingCaptureDeletion,completion:@escaping (String)->Void){
        queue.async{
            guard self.galleryAllowed(),let pending=try? Self.deletionRoot(),let root=try? Self.root(),
                  item.directory.deletingLastPathComponent().standardizedFileURL.path==pending.standardizedFileURL.path,
                  let fresh=Self.pendingEntry(item.directory),fresh.stamp==item.stamp,
                  let sourceStamp=CaptureFileStamp.read(pending,directory:true),let destStamp=CaptureFileStamp.read(root,directory:true),
                  sourceStamp.device==destStamp.device else{
                self.refresh();DispatchQueue.main.async{completion("復元できません。削除待ちの状態を確認してください。")};return
            }
            let name=fresh.directory.lastPathComponent,id=String(name.dropFirst(Self.deletionPrefix.count))
            let restored:Bool={
                let sourceFD=pending.path.withCString{Darwin.open($0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
                guard sourceFD>=0 else{return false};defer{_ = Darwin.close(sourceFD)}
                let destFD=root.path.withCString{Darwin.open($0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
                guard destFD>=0 else{return false};defer{_ = Darwin.close(destFD)}
                guard let ss=Self.fdStamp(sourceFD,directory:true),ss.sameObject(sourceStamp),
                      let ds=Self.fdStamp(destFD,directory:true),ds.sameObject(destStamp),
                      Self.relativeStamp(sourceFD,name:name,directory:true)==fresh.stamp else{return false}
                // No overwrite of an existing original UUID. This moves remaining
                // files only; it cannot recover files previously deleted.
                guard name.withCString({from in id.withCString{to in Darwin.renameatx_np(sourceFD,from,destFD,to,UInt32(RENAME_EXCL))}})==0 else{return false}
                return Self.relativeStamp(destFD,name:id,directory:true)?.sameObject(fresh.stamp)==true
            }()
            self.refresh()
            DispatchQueue.main.async{completion(restored ? "残っていたファイルを撮影フォルダに戻しました。削除済みのファイルは戻りません。":"元の撮影フォルダが使用中、または状態不明です。上書きや追加削除はしません。")}
        }
    }
    func refreshGallery(){queue.async{if self.galleryAllowed(){self.refresh()}}}
    private func updateCapacityEstimate(){
        let format:CaptureProjectionFormat?
        if let d=device{
            let desc=d.activeFormat.formatDescription,dims=CMVideoFormatDescriptionGetDimensions(desc)
            format=CaptureProjectionFormat(width:dims.width,height:dims.height,mediaSubtype:CMFormatDescriptionGetMediaSubType(desc))
        }else{format=nil}
        // Take the latest three *usable* samples of this format, even when more
        // recent captures lack diagnostic data. Unknown data does not imply zero.
        let estimates=Array(capacityHistory.lazy.filter{format != nil && $0.projectionFormat==format}.compactMap(\.projected30Bytes).prefix(3))
        let projected=estimates.max() ?? Self.nominal30Bytes
        let (margin,overflow)=max(Self.nominal30Bytes,projected).addingReportingOverflow(Self.safetyBytes)
        requiredSpace=overflow ? Int64.max:margin
        let required=requiredSpace,count=estimates.count
        DispatchQueue.main.async{self.requiredBytes=required;self.capacityEvidenceCount=count}
    }
    private func refresh(initial:Bool=false){
        let entries:[SavedCapture];let pending:[PendingCaptureDeletion];let rootURL=try? Self.root(),privateRoot=try? Self.deletionRoot()
        var scanIncomplete=false
        if let root=privateRoot,let dirs=try? FileManager.default.contentsOfDirectory(at:root,includingPropertiesForKeys:nil,options:[]){
            pending=dirs.compactMap(Self.pendingEntry)
        }else{pending=[];scanIncomplete=true}
        if let root=rootURL,let dirs=try? FileManager.default.contentsOfDirectory(at:root,includingPropertiesForKeys:[.creationDateKey],options:[]),CaptureFileStamp.read(root,directory:true) != nil{
            entries=dirs.sorted{((try? $0.resourceValues(forKeys:[.creationDateKey]).creationDate) ?? .distantPast) > ((try? $1.resourceValues(forKeys:[.creationDateKey]).creationDate) ?? .distantPast)}.filter{Self.movieURL($0) != self.active}.compactMap{Self.entry($0,cached:self.entryCache[$0])}
        }else{entries=[];scanIncomplete=true}
        self.entryCache=Dictionary(uniqueKeysWithValues:entries.filter{$0.associatedFiles != nil}.map{($0.directory,$0)})
        capacityHistory=entries
        updateCapacityEstimate()
        let free=rootURL.flatMap(Self.capacity)
        var used:Int64?=nil
        if let originals=rootURL.flatMap(Self.total),let retained=privateRoot.flatMap(Self.total){
            let (sum,overflow)=originals.addingReportingOverflow(retained)
            if !overflow{used=sum}
        }
        let scanError=scanIncomplete ? "撮影一覧または削除待ち一覧を読み込めません。表示が不足している可能性があります。":nil
        let usedResult=used
        DispatchQueue.main.async{self.galleryScanError=scanError;self.saved=entries;self.pendingDeletions=pending;self.availableBytes=free;self.storedBytes=usedResult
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
        index=i;updateCapacityEstimate();DispatchQueue.main.async{self.selection=i}
        if foreground && !session.isRunning{session.startRunning()}
        guard exact240(),session.isRunning,foreground else{publish(.unavailable,"240fps読み戻しまたはカメラ起動に失敗しました");return}
        publish(.ready,"240fps設定済み（実績は録画後に診断）")
    }
    private func exact240()->Bool{
        guard let d=device,let i=index,formats.indices.contains(i),d.activeFormat==formats[i],output.connection(with:.video)?.isActive==true else{return false}
        return CMTimeCompare(d.activeVideoMinFrameDuration,target)==0 && CMTimeCompare(d.activeVideoMaxFrameDuration,target)==0
    }
    func start(){queue.async{
        guard self.state == .ready,self.active==nil,!self.needsReprepare,!self.output.isRecording,self.foreground,self.galleryLease==nil else{return}
        guard self.exact240(),self.session.isRunning,let d=self.device else{self.publish(.unavailable,"設定を維持できず録画しません");return}
        do{
            let root=try Self.root()
            self.updateCapacityEstimate()
            guard let free=Self.capacity(root) else{
                self.publish(.ready,"空き容量を確認できないため録画しません。容量を確認してください。");self.refresh();return
            }
            guard free>=self.requiredSpace else{
                let need=ByteCountFormatter.string(fromByteCount:self.requiredSpace,countStyle:.file)
                self.publish(.ready,"空き容量不足。30秒撮影の事前目安は "+need+" です。不要な動画を整理してください。");self.refresh();return
            }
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
            let partial=self.active.map{$0.deletingLastPathComponent()}.flatMap{Self.entry($0)}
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
