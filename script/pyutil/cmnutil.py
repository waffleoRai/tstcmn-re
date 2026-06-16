#!/usr/bin/env python3

import struct

def adjPackFmtStringByteOrder(fmtString, be):
    if be:
        fmtString = ">" + fmtString
    return fmtString

def binToUTF8(sourceBuffer, pos, amt = 0):
    if amt > 0:
        rem = amt
    else:
        rem = len(sourceBuffer) - pos
    epos = pos
    for i in range(rem):
        tpos = pos + i
        mychar = chr(sourceBuffer[tpos])
        if (mychar == '\0'):
            epos = tpos
            break
    if epos <= pos:
        return ""
    subbuffer = sourceBuffer[pos:epos] 
    return subbuffer.decode("utf-8")

def binToUTF16VLS(sourceBuffer, pos, be = False):
    fstr = adjPackFmtStringByteOrder("H", be)
    encname = "utf-16-le"
    if be:
        encname = "utf-16-be"
    rawup = struct.unpack_from(fstr, sourceBuffer, pos)
    slen = rawup[0]
    spos = pos + 2
    epos = spos + (slen << 1)
    subbuffer = sourceBuffer[spos:epos]
    return subbuffer.decode(encname)

def encodeUTF8To(targetBuffer, myString, pos, padTo = 0):
    #Return len
    enc = bytes(myString, "utf-8")
    slen = len(enc)
    t_end = pos + slen
    targetBuffer[pos:t_end] = enc
    if (padTo > 0):
        while (slen < padTo):
            targetBuffer[t_end] = 0
            slen += 1
            t_end += 1
    return slen

class SimpleFileRef:
    def __init__(self):
        self.filePath = None
        self.offset = 0
        self.size = 0
        
        self.address = 0 #For reference
        
    def loadData(self):
        #Loads data into byte array
        bb = None
        with open(self.filePath, "rb") as fhandle:
            fhandle.seek(self.offset)
            bb = fhandle.read(self.size)
        return bytearray(bb)
    
class DataBlockRef:
    def __init__(self):
        self.address = 0
        self.size = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = "II"
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)   
        self.address = valraw[0]
        self.size = valraw[1]
        return 8
        
    def writeBin(self, be):
        fstr = "II"
        if be:
            fstr = ">" + fstr
        return struct.pack(fstr, self.address, self.size)    