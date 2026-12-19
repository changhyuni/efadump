-- SPDX-License-Identifier: BSD-2-Clause
-- Optional postdissector. Keeps Wireshark's built-in JSON and Exported PDU trees.
-- Does not replace an existing DLT decoder or register a network port.
local proto = Proto("efadump", "efadump event")
-- Keep the numeric code available for all providers and unknown statuses.
local efa_status = {
    [10] = "receiver not ready",
    [13] = "peer stopped responding",
    [15] = "peer never responded"
}
local fields = {
    op        = ProtoField.string("efadump.op", "Operation"),
    status    = ProtoField.string("efadump.status", "Result"),
    source    = ProtoField.string("efadump.source", "Observation point"),
    provider  = ProtoField.string("efadump.provider", "Provider family"),
    pid       = ProtoField.uint32("efadump.pid", "Process ID", base.DEC),
    tid       = ProtoField.uint32("efadump.tid", "Thread ID", base.DEC),
    bytes     = ProtoField.uint64("efadump.bytes", "Operation size (bytes)", base.DEC),
    call_ns   = ProtoField.uint64("efadump.call_ns", "Function duration (ns)", base.DEC),
    rc        = ProtoField.int32("efadump.rc", "Return code", base.DEC),
    mr        = ProtoField.string("efadump.mr", "Capture-local MR tag"),
    remote    = ProtoField.string("efadump.remote", "Requested remote access"),
    hmem      = ProtoField.string("efadump.hmem", "Declared memory interface"),
    dmabuf    = ProtoField.bool("efadump.dmabuf", "DMA-BUF path"),
    synthetic = ProtoField.bool("efadump.synthetic", "Synthetic example"),
    incomplete= ProtoField.bool("efadump.incomplete", "Incomplete metadata"),
    cq_err    = ProtoField.int32("efadump.cq_err", "CQ error", base.DEC),
    efa_status= ProtoField.string("efadump.efa_status", "EFA completion status"),
    prov_errno= ProtoField.int32("efadump.prov_errno", "Provider error", base.DEC)
}
proto.fields = fields
local retry = ProtoExpert.new("efadump.retry","Retryable return",expert.group.RESPONSE_CODE,expert.severity.NOTE)
local failure = ProtoExpert.new("efadump.failure","Operation or completion error",expert.group.RESPONSE_CODE,expert.severity.WARN)
proto.experts = {retry, failure}

-- Match only this writer's ordered, bounded Upper PDU tags and version marker.
-- The canonical efadump/1 schema contains flat values and controlled ASCII enums.
local function unpack_event(tvb)
    local n = tvb:len()
    if n < 32 or n > 8192 or tvb(0,4):uint() ~= 0x000c0004 or tvb(4,4):string() ~= "json" then return end
    local pos,info = 8,nil
    for _,wanted in ipairs({33,36,0}) do
        if pos+4 > n or tvb(pos,2):uint() ~= wanted then return end
        local size = tvb(pos+2,2):uint()
        pos = pos + 4
        if pos+size > n or size%4 ~= 0 or (wanted == 0 and size ~= 0) then return end
        if wanted == 36 then
            if size == 0 or size > 1024 then return end
            info = tvb(pos,size):raw():gsub("%z+$","")
        end
        pos = pos + size
    end
    if n-pos < 25 then return end
    local json = tvb(pos):raw()
    if not json:find('^{"format":"efadump/1",') then return end
    return json,info,pos
end
function proto.dissector(tvb,pinfo,tree)
    local json,info,offset = unpack_event(tvb)
    if not json then return end
    local function word(k) return json:match('"'..k..'":"([%w_%-;]+)"') end
    local function number(k) return json:match('"'..k..'":(%-?%d+)[,}]') end
    local op,status,pid = word("op"),word("status"),number("pid")
    if not op or not status or not pid or tonumber(pid) < 1 or tonumber(pid) > 2147483647 then return end
    local t = tree:add(proto,tvb(offset),"efadump  ·  "..op.."  ·  "..status.."  ·  PID "..pid)
    for _,key in ipairs({"op","status","source","provider","mr","remote","hmem"}) do
        local v = word(key)
        if v and #v < 64 then t:add(fields[key],v) end
    end
    for _,key in ipairs({"pid","tid","rc","cq_err","prov_errno"}) do
        local v = number(key)
        if v then
            local x = tonumber(v)
            if x and x>=-2147483648 and x<=2147483647 and (x>=0 or (key~="pid" and key~="tid")) then t:add(fields[key],x) end
        end
    end
    local provider = word("provider")
    if op=="CQ_ERR" and (provider=="efa" or provider=="efa-direct") then
        local code = number("prov_errno")
        local name = code and efa_status[tonumber(code)]
        if name then t:add(fields.efa_status, name):set_generated() end
    end
    for _,key in ipairs({"bytes","call_ns"}) do
        local v = number(key)
        if v and not v:find("-") and (#v<20 or (#v==20 and v<="18446744073709551615")) then
            t:add(fields[key],UInt64.new(v))
        end
    end
    for _,key in ipairs({"dmabuf","synthetic","incomplete"}) do
        t:add(fields[key],json:find('"'..key..'":true',1,true)~=nil)
    end
    if status=="retry" then t:add_proto_expert_info(retry) end
    if status=="error" then t:add_proto_expert_info(failure) end
    pinfo.cols.protocol:set("EFADUMP")
    if info and not info:find("%c") then pinfo.cols.info:set(info) end
end
register_postdissector(proto)
