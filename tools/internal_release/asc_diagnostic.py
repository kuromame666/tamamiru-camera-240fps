"""Read-only diagnostics; never a source of authorization for upload."""
import json,ssl,urllib.error,datetime,re
from team_adapter import ReadOnlyASC,ORIGIN,make_jwt,valid_id
from upload_policy_model import need,Reject

# Exact allowlist. Unknown/new/malformed/mixed codes are not printed.
ERROR_CODES={"FORBIDDEN":"FORBIDDEN","FORBIDDEN_ERROR":"FORBIDDEN",
             "FORBIDDEN.REQUIRED_AGREEMENTS_MISSING_OR_EXPIRED":"AGREEMENT",
             "NOT_AUTHORIZED":"AUTHORIZATION","UNAUTHORIZED":"AUTHORIZATION",
             "PARAMETER_ERROR":"PARAMETER"}
HTTP_CODES={400:"BAD_REQUEST",401:"UNAUTHORIZED",403:"FORBIDDEN",404:"NOT_FOUND",429:"RATE_LIMIT"}
STAGES=frozenset(("ASC_APP","ASC_BUILDS","ASC_UPLOADS","ASC_UPLOAD_LINKAGES","ASC_UPLOAD_DETAILS","ASC_GROUPS","ASC_GROUP_ATTRS","ASC_APP_TESTERS","ASC_GROUP_TESTERS","ASC_PREFLIGHT_FRESHNESS"))
def error_category(error):
    try:
        raw=error.read(65537)
        if type(raw) is not bytes or len(raw)>65536:return "UNKNOWN"
        def unique(pairs):
            result={}
            for k,v in pairs:need(k not in result);result[k]=v
            return result
        obj=json.loads(raw,object_pairs_hook=unique)
        need(type(obj) is dict and type(obj["errors"]) is list and 0<len(obj["errors"])<=20)
        cats=[]
        for item in obj["errors"]:
            need(type(item) is dict and type(item["code"]) is str and item.get("status")==str(error.code))
            cats.append(ERROR_CODES.get(item["code"],"UNKNOWN"))
        return cats[0] if len(set(cats))==1 else "UNKNOWN"
    except (ValueError,KeyError,TypeError,AttributeError,OSError,Reject):return "UNKNOWN"
    finally:
        try:error.close()
        except (OSError,AttributeError):pass

class ReadFailure(Reject):
    def __init__(self,status,category):self.status=status;self.category=category;super().__init__()

class DiagnosticASC(ReadOnlyASC):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.start=self.now();self.stage="ASC_APP";self.direct_requests=0
        self.app_path="/v1/apps/"+self.g["app_id"]
        self.linkages=self.app_path+"/relationships/buildUploads"
        self.paths.add(self.linkages)
        self.issued=set()

    def marker(self,stage,result,count=None):
        need(stage in STAGES and result in {"PASS","REJECTED","UNKNOWN","SKIPPED","DIRECT","RELATIONSHIP","MATCH","NONEMPTY"})
        need(count is None or (type(count) is int and 0<=count<=10000))
        print("ASC_GET_DIAGNOSTIC stage="+stage+" result="+result+("" if count is None else " count="+str(count)),flush=True)

    def mark(self,stage):
        need(stage in STAGES);self.stage=stage
        # Existing public diagnostic class has old stage allowlist. Preserve it
        # and map new relationship stages onto the original upload category.
        super().mark("ASC_UPLOADS" if stage in {"ASC_UPLOAD_LINKAGES","ASC_UPLOAD_DETAILS"} else stage)

    def _fetch(self,url,path):
        need(path in self.paths and 0<=self.now()-self.start<=60)
        if path==self.app_path+"/buildUploads":self.direct_requests+=1
        allowed_url=self._url(url,path)
        need(allowed_url not in self.issued);self.issued.add(allowed_url)
        scope=path+("?filter[apps]="+self.g["app_id"] if path=="/v1/betaTesters" else "")
        token=make_jwt(self.key,tuple(self.g.items()),scope,self.now())
        try:
            value=self.transport(allowed_url,token)
            need(0<=self.now()-self.start<=60 and self.now()<self.g["_expires_at"])
            return value
        except urllib.error.HTTPError as error:
            status=error.code
            cat=error_category(error)
            label=HTTP_CODES.get(status,"SERVER_ERROR" if type(status) is int and 500<=status<=599 else "OTHER")
            print("ASC_GET_ERROR stage="+self.stage+" http="+label+" code="+cat,flush=True)
            if self.diag is not None:self.diag.set_asc_category({"BAD_REQUEST":"HTTP_BAD_REQUEST","UNAUTHORIZED":"HTTP_UNAUTHORIZED","FORBIDDEN":"HTTP_FORBIDDEN","NOT_FOUND":"HTTP_NOT_FOUND","RATE_LIMIT":"HTTP_RATE_LIMIT","SERVER_ERROR":"HTTP_SERVER_ERROR","OTHER":"HTTP_OTHER"}[label])
            raise ReadFailure(status,cat) from None
        except (urllib.error.URLError,TimeoutError,ssl.SSLError,OSError):
            print("ASC_GET_ERROR stage="+self.stage+" http=TRANSPORT code=UNKNOWN",flush=True)
            if self.diag is not None:self.diag.set_asc_category("HTTPS_TRANSPORT_ERROR")
            raise Reject() from None

    def attempt(self,stage,fn):
        self.mark(stage)
        try:
            rows=fn()
            self.marker(stage,"PASS",len(rows) if type(rows) is list else None)
            return rows
        except (Reject,KeyError,TypeError,ValueError,AttributeError):
            self.marker(stage,"UNKNOWN")
            return None

    def verify_detail(self,row):
        need(type(row) is dict and row["type"]=="buildUploads" and valid_id(row["id"]))
        a=row["attributes"]
        need(type(a) is dict and all(type(a[k]) is str and bool(a[k]) for k in ("cfBundleShortVersionString","cfBundleVersion","createdDate","platform")))
        need(a["platform"]=="IOS")
        date=datetime.datetime.fromisoformat(a["createdDate"].replace("Z","+00:00"))
        need(date.tzinfo is not None)
        need(type(a["state"]) is dict and type(a["state"]["state"]) is str and a["state"]["state"] in {"AWAITING_UPLOAD","PROCESSING","UPLOAD_COMPLETE","COMPLETE","FAILED"})
        return a["cfBundleShortVersionString"]==self.g["version"] and a["cfBundleVersion"]==self.g["build"]

    def upload_list(self):
        self.mark("ASC_UPLOADS")
        path=self.app_path+"/buildUploads"
        route="DIRECT";rows=None
        try:
            rows=self.all(path,"buildUploads")
            self.marker("ASC_UPLOADS","DIRECT",len(rows))
        except ReadFailure as e:
            self.marker("ASC_UPLOADS","UNKNOWN")
            # Only first direct request 403; never mask partial/contradictory
            # page evidence with an alternate route.
            if e.status!=403 or self.direct_requests!=1 or e.category in {"AGREEMENT","AUTHORIZATION","PARAMETER"}:return None,False
            route="RELATIONSHIP"
            rows=self.attempt("ASC_UPLOAD_LINKAGES",lambda:self.all(self.linkages,"buildUploads"))
            if rows is None:return None,False
            self.marker("ASC_UPLOAD_LINKAGES","RELATIONSHIP",len(rows))
        except (Reject,KeyError,TypeError,ValueError,AttributeError):
            self.marker("ASC_UPLOADS","UNKNOWN");return None,False
        if not rows:return rows,route=="RELATIONSHIP"
        self.mark("ASC_UPLOAD_DETAILS")
        try:
            # Bounded diagnostic, never a release override. Only get detail IDs
            # that were returned by this exact app relationship, never arbitrary.
            need(len(rows)<=20)
            if route=="RELATIONSHIP":
                details=[]
                for row in rows:
                    detail_path="/v1/buildUploads/"+row["id"];self.paths.add(detail_path)
                    obj=self._fetch(ORIGIN+detail_path,detail_path)
                    need(type(obj) is dict and "errors" not in obj)
                    d=obj["data"];need(type(d) is dict and d["id"]==row["id"])
                    details.append(d)
            else:details=rows
            matches=sum(self.verify_detail(row) for row in details)
            self.marker("ASC_UPLOAD_DETAILS","PASS",len(details))
            self.marker("ASC_UPLOAD_DETAILS","MATCH",matches)
        except (Reject,KeyError,TypeError,ValueError,AttributeError):
            self.marker("ASC_UPLOAD_DETAILS","UNKNOWN")
            return None,False
        return rows,route=="RELATIONSHIP"

    def diagnose(self):
        def app():
            o=self._fetch(ORIGIN+self.app_path,self.app_path)
            need(type(o) is dict and "errors" not in o and o["data"]["type"]=="apps" and o["data"]["id"]==self.g["app_id"] and o["data"]["attributes"]["bundleId"]==self.g["bundle"])
            return True
        if not self.attempt("ASC_APP",app):need(False)
        builds=self.attempt("ASC_BUILDS",lambda:self.all(self.app_path+"/builds","builds"))
        uploads,alt=self.upload_list()
        group=self.g["group_id"];tester=self.g["owner_tester_id"]
        groups=self.attempt("ASC_GROUPS",lambda:self.all(self.app_path+"/betaGroups","betaGroups"))
        group_found=groups is not None and sum(row["id"]==group for row in groups)==1
        def group_policy():
            need(group_found and len(groups)==1)
            attr=groups[0]["attributes"]
            need(attr["isInternalGroup"] is True and attr["hasAccessToAllBuilds"] is False and attr["publicLinkEnabled"] is False)
            return True
        group_ok=self.attempt("ASC_GROUP_ATTRS",group_policy)
        app_testers=self.attempt("ASC_APP_TESTERS",lambda:self.all("/v1/betaTesters","betaTesters"))
        group_testers=self.attempt("ASC_GROUP_TESTERS",lambda:self.all("/v1/betaGroups/"+group+"/betaTesters","betaTesters")) if group_found else None
        if not group_found:self.marker("ASC_GROUP_TESTERS","SKIPPED")
        for name,result in (("ASC_APP_TESTERS",app_testers),("ASC_GROUP_TESTERS",group_testers)):
            if result is not None:self.marker(name,"MATCH",sum(r["id"]==tester for r in result))
        self.mark("ASC_PREFLIGHT_FRESHNESS")
        fresh=0<=self.now()-self.start<=60 and self.now()<self.g["_expires_at"]
        self.marker("ASC_PREFLIGHT_FRESHNESS","PASS" if fresh else "UNKNOWN")
        # Strict first release: a nonempty count, any uncertainty or wrong owner
        # mapping rejects. A diagnostic pass is NOT authority to upload.
        need(fresh and builds==[] and uploads==[] and group_ok is True and app_testers is not None and group_testers is not None and [r["id"] for r in app_testers]==[tester] and [r["id"] for r in group_testers]==[tester])
        if self.diag is not None:self.diag.set_asc_category("PASS")
        return alt
