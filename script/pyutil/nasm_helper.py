#!/usr/bin/env python3

import struct
import datetime

def getdtstr():
    now = datetime.datetime.now()
    return "[" + str(now) + "]"

def nextProcessedLine(inHandle):
    rawLine = inHandle.readline()
    if not rawLine:
        return None
    return rawLine.strip()

def blockBreakLine(rawLineString):
    if not rawLineString:
        return True
    if rawLineString is None:
        return True    
    
    lineString = rawLineString.strip()
    scIndex = lineString.find(";")
    if scIndex >= 0:
        lineString = lineString[0:scIndex]
    #if lineString.startswith("ALIGN"):
    #    return True
    if lineString.startswith("SECTION"):
        return True
    colonIndex = lineString.find(":")
    if colonIndex > 0:
        #Look for other syntax characters that give it a non-label meaning...
        cidx2 = lineString.find("[")
        if cidx2 >= 0:
            return False
        return True
    return False

def testNumLiteralString(mystring):
    if mystring.startswith("0x"):
        try:
            int(mystring[2:], 16)
            return True
        except:
            return False
    elif mystring.endswith("H") or mystring.endswith("h"):
        try:
            int(mystring[:-1], 16)
            return True
        except:
            return False    
    elif mystring.startswith("0"):
        try:
            int(mystring[1:], 8)
            return True
        except:
            return False     
    elif ("." in mystring) or ("e" in mystring) or ("E" in mystring):
        try:
            float(mystring)
            return True
        except:
            return False
    try:
        int(mystring)
        return True
    except:
        return False  

def parseNumber(numstr):
    if numstr.startswith("0x"):
        return int(numstr[2:], 16)
    elif numstr.endswith("H") or numstr.endswith("h"):
        return int(numstr[:-1], 16)
    elif numstr.startswith("0"):
        return int(numstr[1:], 8)
    elif ("." in numstr) or ("e" in numstr) or ("E" in numstr):
        return float(numstr)
    return int(numstr)

def bytes2cstr(bytelist):
    outstr = ""
    for b in bytelist:
        if b == 0:
            break
        outstr += chr(b)
    return outstr

def lebytes2ustr(bytelist):
    outstr = ""
    low = True
    word = 0
    for b in bytelist:
        if low:
            word = b & 0xff
            low = False
        else:
            word |= (b << 8)
            if word == 0:
                break
            low = True
            outstr += chr(word)
    return outstr

def symReplaceSubstring(ss, replMapObj):
    if ss.startswith("["):
        return "[" + symReplaceSubstring(ss[1:], replMapObj)
    elif ss.endswith("]"):
        return symReplaceSubstring(ss[:-1], replMapObj) + "]"
    
    if "+" in ss:
        outstr = ""
        ssl = ss.split("+")
        firstItem = True
        for ssi in ssl:
            if not firstItem:
                outstr += "+"
            else:
                firstItem = False
            sscheck = symReplaceSubstring(ssi, replMapObj)    
            outstr += sscheck
        return outstr
    
    if "-" in ss:
        outstr = ""
        ssl = ss.split("-")
        firstItem = True
        for ssi in ssl:
            if not firstItem:
                outstr += "-"
            else:
                firstItem = False
            sscheck = symReplaceSubstring(ssi, replMapObj)    
            outstr += sscheck
        return outstr
    
    if "*" in ss:
        outstr = ""
        ssl = ss.split("*")
        firstItem = True
        for ssi in ssl:
            if not firstItem:
                outstr += "*"
            else:
                firstItem = False
            sscheck = symReplaceSubstring(ssi, replMapObj)    
            outstr += sscheck
        return outstr     
    
    #Actual replacement scan
    sslen = len(ss)
    if sslen < replMapObj.minLen:
        return ss
    
    if ss in replMapObj.rawmap:
        return replMapObj.rawmap[ss]
    
    #Test if it's a numeric literal...
    if testNumLiteralString(ss):
        return ss
    
    if ss in replMapObj.exports:
        return ss
    
    replMapObj.problemStrings[ss] = True
    
    replDone = False
    for tl in replMapObj.lenList:
        if replDone:
            break
        if tl <= sslen:
            lmap = replMapObj.lenlookup[tl]
            for key in lmap:
                if key in ss:
                    val = lmap[key]
                    ss = ss.replace(key, val)
                    replDone = True
                    break
        else:
            break
    
    return ss
    
    
def symReplaceParam(pstr, replMapObj):
    outstr = ""
    pstrParts = pstr.split()
    firstItem = True
    for ss in pstrParts:
        if not firstItem:
            outstr += " "
        else:
            firstItem = False
        sscheck = symReplaceSubstring(ss, replMapObj)
        outstr += sscheck
    return outstr
    

class SymReplaceMap:
    def __init__(self):
        self.lenlookup = {}
        self.lenList = []
        self.minLen = 1000000000
        self.rawmap = None
        self.exports = []
        
        self.problemStrings = {} #DEBUG
        
    def loadMap(self, rawMap):
        for key in rawMap:
            val = rawMap[key]
            klen = len(key)
            if klen < self.minLen:
                self.minLen = klen
            if klen in self.lenlookup:
                lmap = self.lenlookup[klen]
                lmap[key] = val
            else:
                lmap = {}
                lmap[key] = val
                self.lenlookup[klen] = lmap
        #Dictionary should be sorted, but this is just in case
        for n in self.lenlookup:
            self.lenList.append(n)
        self.lenList.sort()
        self.rawmap = rawMap

class NasmInst:
    def __init__(self):
        self.mnemonic = None
        self.params = []
        self.address = 0
        self.comment = None
        
    def __str__(self):
        mystr = self.mnemonic
        if self.params:
            first = True
            for pstr in self.params:
                if first:
                    mystr = mystr + "\t" + pstr
                    first = False
                else:       
                    mystr = mystr + ", " + pstr
        return mystr
    
    def __repr__(self):
        return self.__str__()
    
    def binSize(self):
        #Try to calculate from comment because idfwt map it for all x86 instructions
        if self.comment is not None:
            csplit = self.comment.split(";")
            lastcomment = csplit[-1]
            cidx = lastcomment.find("_")
            if cidx >= 0:
                bincmt = lastcomment[(cidx+1):].strip()
                binspl = bincmt.split()
                ll = 0
                for s in binspl:
                    if s.endswith(".") or s.endswith(","):
                        s = s[:-1]

                    if (len(s) > 2):
                        cidx = s.find("(")
                        if cidx >= 0:
                            #Subtract 3
                            ll += round((len(s) - 3) / 2)
                        else:
                            cidx = s.find(".")
                            if cidx >= 0:
                                #Assumed float
                                ll += 4
                            else:
                                ll += round(len(s) / 2)
                    else:
                        ll += 1
                return ll
        return 0
    
    def data2Bytes(self):
        mybytes = []
        if (self.mnemonic == "db"):
            for pstr in self.params:
                n = parseNumber(pstr)
                mybytes.append(n)
        elif (self.mnemonic == "dw"):
            for pstr in self.params:
                n = parseNumber(pstr)
                b = n & 0xff
                mybytes.append(b)
                b = (n >> 8) & 0xff
                mybytes.append(b)
        elif (self.mnemonic == "dd"):
            for pstr in self.params:
                n = parseNumber(pstr)
                if isinstance(n, float):
                    mybytes = bytearray(struct.pack("f", n)) 
                else:
                    shamt = 0
                    for i in range(4):
                        b = (n >> shamt) & 0xff
                        mybytes.append(b)
                        shamt += 8
        return bytearray(mybytes)
    
    def data2Numbers(self):
        outlist = []
        if (self.mnemonic == "db"):
            for pstr in self.params:
                n = parseNumber(pstr)
                outlist.append(n)
        elif (self.mnemonic == "dw"):
            for pstr in self.params:
                n = parseNumber(pstr)
                outlist.append(n)
        elif (self.mnemonic == "dd"):
            for pstr in self.params:
                n = parseNumber(pstr)
                outlist.append(n)
        return outlist    
    
    def replaceSymRefs(self, replMapObj):
        #Scan param strings for replacables. Probably slow because I am lazy.
        if self.params:
            old_params = self.params
            self.params = []
            for pstr in old_params:
                if len(pstr) >= replMapObj.minLen:
                    pstrcheck = symReplaceParam(pstr, replMapObj)
                    pstr = pstrcheck
                self.params.append(pstr)
    
    def readNasmLine(self, lineString):
        lineString = lineString.strip()
        commentSplit = lineString.split(";")
        elementCount = len(commentSplit)
        
        #Parse instruction
        instStr = commentSplit[0].rstrip()
        ilen = len(instStr)
        spllist = instStr.split()
        self.mnemonic = spllist[0]
        mnelen = len(self.mnemonic)
        instStr = instStr[mnelen:].lstrip()
        spllist = instStr.split(",")
        for splitem in spllist:
            splitem = splitem.strip()
            self.params.append(splitem)
        
        #Parse comment(s)
        if elementCount > 1:
            lastComment = commentSplit[elementCount-1].strip()
            if len(lastComment) < 8:
                #Sometimes the annotation has an extra semicolon, like with data
                # in this case, use prior comment
                if elementCount > 2:
                    lastComment = commentSplit[elementCount-2].strip()
                else:
                    lastComment = None
                    
            if lastComment is not None:
                #Last comment should contain address
                try:
                    self.address = int(lastComment[0:8], 16)
                except:
                    self.address = 0 #Not a valid number
                
            #Put total comment back together...
            self.comment = lineString[ilen:].lstrip()
            
    def printAsLine(self, outHandle):
        outHandle.write("\t\t" + self.mnemonic)
        if self.params:
            isfirst = True
            for pstr in self.params:
                if isfirst:
                    outHandle.write("\t" + pstr)
                    isfirst = False
                else:
                    outHandle.write(", " + pstr) 
        if self.comment is not None:
            outHandle.write(self.comment)
        outHandle.write("\n")
    
class NasmBlock:
    def __init__(self):
        self.label = None
        self.labelComment = None
        self.address = 0
        self.contents = [] #NasmInst or strings
        
        self.altBlock = None
        self.nextBlock = None
        
    def __str__(self):
        return self.label
    
    def __repr__(self):
        return self.__str__()
    
    def replaceSymRefs(self, replMapObj):
        if self.label in replMapObj.rawmap:
            self.label = replMapObj.rawmap[self.label]
        for citem in self.contents:
            if isinstance(citem, NasmInst):
                citem.replaceSymRefs(replMapObj)
        if self.altBlock is not None:
            self.altBlock.replaceSymRefs(replMapObj)
                
    def getAllLabels(self):
        lbllist = [self.label]
        if self.altBlock is not None:
            altlbls = self.altBlock.getAllLabels()
            if altlbls is not None:
                lbllist.extend(altlbls)
        return lbllist
                
    def splitMe(self, addr):
        if addr <= self.address:
            return None
        
        #Find where in conetnts to split
        spli = 0
        c1 = None
        for citem in self.contents:
            if isinstance(citem, NasmInst):
                if citem.address >= addr:
                    c1 = citem
                    break
            spli += 1
            
        if (spli >= len(self.contents)) or (c1 is None):
            return None
        
        nblock = NasmBlock()
        nblock.contents = self.contents[spli:]
        self.contents = self.contents[0:spli]
        nblock.address = c1.address
        nblock.label = f"L_{nblock.address:08X}"
        
        self.nextBlock = nblock;
        return nblock
    
    def assignAddress(self, addr):
        #Also sets for all alts, allowing chaining
        self.address = addr
        if self.altBlock is not None:
            self.altBlock.assignAddress(addr)
                
    def data2cstr(self):
        old_contents = self.contents
        self.contents = []
        bytelist = []
        strend = False
        for citem in old_contents:
            if not strend:
                cbytes = citem.data2Bytes()
                tot = len(cbytes)
                inclCount = 0
                for b in cbytes:
                    bytelist.append(b)
                    if (b == 0):
                        strend = True
                        break
                    inclCount += 1
                
                if strend:
                    newi = NasmInst()
                    newi.mnemonic = "dstr"
                    newi.address = self.address
                    newi.comment = f";  {newi.address:08X}"
                    self.contents.append(newi)
                    newi.params.append("'" + bytes2cstr(bytelist) + "'")
                    if inclCount < tot:
                        newi = NasmInst()
                        newi.mnemonic = "db"
                        newi.address = citem.address + inclCount
                        newi.comment = f";  {newi.address:08X}"
                        rem = tot - inclCount
                        for i in range(rem):
                            j = i + inclCount
                            newi.params.append(f"{bytelist[j]:08X}H")
                        self.contents.append(newi)
            else:
                #As-is
                self.contents.append(citem)
        
    def data2ustr(self):  
        #U16, LE
        old_contents = self.contents
        self.contents = []
        bytelist = []
        strend = False
        low = True
        lastb = -1
        for citem in old_contents:
            if not strend:
                cbytes = citem.data2Bytes()
                tot = len(cbytes)
                inclCount = 0
                for b in cbytes:
                    bytelist.append(b)
                    if low:
                        low = False
                    else:
                        low = True
                        if (b == 0) and (lastb == 0):
                            strend = True
                            break                        
                    inclCount += 1
                    lastb = b
                
                if strend:
                    newi = NasmInst()
                    newi.mnemonic = "dustr"
                    newi.address = self.address
                    newi.comment = f";  {newi.address:08X}"
                    self.contents.append(newi)
                    newi.params.append("'" + lebytes2ustr(bytelist) + "'")
                    if inclCount < tot:
                        newi = NasmInst()
                        newi.mnemonic = "db"
                        newi.address = citem.address + inclCount
                        newi.comment = f";  {newi.address:08X}"
                        rem = tot - inclCount
                        for i in range(rem):
                            j = i + inclCount
                            newi.params.append(f"{bytelist[j]:08X}H")
                        self.contents.append(newi)
            else:
                #As-is
                self.contents.append(citem)        
        
    def data2f32(self):
        old_contents = self.contents
        self.contents = []
        bytelist = []
        listpos = 0
        ddadded = 0
        for citem in old_contents:
            cbytes = citem.data2Bytes()
            ipos = 0
            for b in cbytes:
                bytelist.append(b)
                listpos += 1
                if listpos >= 4:
                    newi = NasmInst()
                    newi.mnemonic = "dd"
                    newi.address = self.address + (ddadded * 4)
                    newi.comment = f";  {newi.address:08X}"
                    new.params.append(str(struct.unpack('f', bytearray(bytelist))))
                    self.contents.append(newi)
                    bytelist = []
                    listpos = 0
                    ddadded += 1
                ipos += 1
                
        #If there's anything left over in the byte list, put as db
        if bytelist:
            newi = NasmInst()
            newi.mnemonic = "db"
            newi.address = self.address + (ddadded * 4)
            newi.comment = f";  {newi.address:08X}"
            for b in bytelist:
                newi.params.append(f"{b:08X}H")
            self.contents.append(newi)
    
    def readNasm(self, inHandle, labelLine):
        #Read until hit another label or directive (ALIGN, SECTION)
        #Keep empty lines
        #Returns first line not part of block
        
        #Get label line info
        extraStr = None
        cidx1 = labelLine.find(":")
        self.label = labelLine[0:cidx1].strip()
        cidx2 = labelLine.find(";")
        if cidx2 >= 0:
            self.labelComment = labelLine[(cidx2+1):].strip()
            extraStr = labelLine[(cidx1 + 1):cidx2]
        else:
            extraStr = labelLine[(cidx1 + 1):]
            
        if (not extraStr) or extraStr.isspace():
            extraStr = None
        
        lasti = None
        if extraStr is not None:
            firstcmd = extraStr
            if self.labelComment is not None:
                firstcmd = firstcmd + "\t;" + self.labelComment
                self.labelComment = None
                myinst = NasmInst()
                myinst.readNasmLine(firstcmd)
                self.contents.append(myinst)
                lasti = myinst
                if self.address == 0:
                    self.address = myinst.address            
        
        #Read content lines
        myline = inHandle.readline()
        bool_readnext = True
        while (myline is not None) and (not blockBreakLine(myline)):
            myline = myline.strip()
            bool_readnext = True
            if myline and (not myline.isspace()):
                if myline[0] == ';':
                    #See if filler designation...
                    cstrip = myline[1:].lstrip()
                    if cstrip.startswith("Filling space:"):
                        self.contents.append(myline) #As marker
                        aa = lasti.address + lasti.binSize()
                        myline = inHandle.readline()
                        bool_readnext = False
                        while myline and (myline[0] == ';'):
                            cstrip = myline[1:].strip()
                            if cstrip.startswith("Filling space:"): #New fill
                                break
                            if cstrip.startswith("db"):
                                #Add as proper instruction
                                newi = NasmInst()
                                newi.readNasmLine(cstrip)
                                newi.address = aa
                                newi.comment = "; " + f"{aa:08X}"
                                self.contents.append(newi)
                                lasti = newi
                                aa = aa + len(newi.params)
                            else: 
                                self.contents.append(myline.strip())
                                
                            myline = inHandle.readline()
                    else:    
                        self.contents.append(myline)
                elif myline.startswith("ALIGN"):
                    #Comment out
                    self.contents.append("; " + myline)
                else:
                    myinst = NasmInst()
                    myinst.readNasmLine(myline)
                    self.contents.append(myinst)
                    lasti = myinst
                    if self.address == 0:
                        self.address = myinst.address
            else:
                self.contents.append(myline)
                
            if bool_readnext:
                myline = inHandle.readline()
        
        #Return next unparsed line
        return myline
    
    def printBlockTo(self, outHandle):
        outHandle.write(self.label + ":")
        if self.labelComment is not None:
            outHandle.write(";" + self.labelComment)
            
        outHandle.write("\n")
        
        if self.altBlock is not None:
            self.altBlock.printBlockTo(outHandle)
            outHandle.write("\n")            
        
        if self.contents:
            for citem in contents:
                if isinstance(citem, str):
                    outHandle.write(citem + "\n")
                else:
                    citem.printAsLine(outHandle)
                    
        if self.nextBlock is not None:
            self.nextBlock.printBlockTo(outHandle)
            
class NasmSec:
    def __init__(self):
        self.name = None
        self.align = 1
        self.execFlag = False #"exec" if true "noexec" if false
        self.comment = None
        
        self.contents = [] #Strings or blocks
        self.blockNameMap = {}
        self.blockAddrMap = {}
        
    def __str__(self):
        return self.name
    
    def __repr__(self):
        return self.__str__()
    
    def newBlock(self, addr):
        contaddr = 0
        a = addr
        while not a in self.blockAddrMap:
            a -= 1
            if a <= 0:
                break
        
        contaddr = a
        if (a <= 0) or (not contaddr in self.blockAddrMap):
            return None
        
        splblock = self.blockAddrMap[contaddr]
        nblock = splblock.splitMe(addr)
        if nblock is not None:
            self.blockAddrMap[nblock.address] = nblock
            self.blockNameMap[nblock.label] = nblock
        return nblock
        
    
    def readNasm(self, inHandle, startLine, verbose):
        #DBG_testsymname="?_003794"
        
        cidx = startLine.find(";")
        if (cidx > 0):
            self.comment = startLine[(cidx+1):]
            startLine = startLine[0:cidx].strip()
        
        splist = startLine.split()
        self.name = splist[1]
        if splist[3] == "exec":
            self.execFlag = True
            
        if verbose:
            print("Working on section \"" + self.name + "\"...")
            
        alignstr = splist[2]
        splist = alignstr.split("=")
        self.align = int(splist[1].strip())
        
        #Read content lines
        myline = nextProcessedLine(inHandle)
        blockCount = 0
        lastHangingBlock = None
        while (myline is not None) and (not myline.startswith("SECTION")):
            if myline and not myline.isspace():
                if myline[0] == ';':
                    self.contents.append(myline)
                    myline = nextProcessedLine(inHandle)
                else:
                    colidx = myline.find(":")
                    if colidx > 0:
                        myblock = NasmBlock()
                        myline = myblock.readNasm(inHandle, myline)
                        if myblock.label in self.blockNameMap:
                            if myblock.address > 0:
                                twinblock = self.blockNameMap[myblock.label]
                                if twinblock.address == 0:
                                    print("WARNING: Block \"" + myblock.label + "\" previously defined above! Overwriting previous empty definition...")
                                    self.contents.append(myblock)
                                    self.blockNameMap[myblock.label] = myblock  
                                    self.blockAddrMap[myblock.address] = myblock 
                                else:
                                    print("WARNING: Block \"" + myblock.label + "\" previously defined above! Ignoring re-definition...")
                            else:
                                if verbose:
                                    print("WARNING: Block \"" + myblock.label + "\" previously defined above! Ignoring empty re-definition...")
                        else:
                            if lastHangingBlock is not None:
                                if myblock.address > 0:
                                    lastHangingBlock.assignAddress(myblock.address)
                                    if verbose:
                                        print("WARNING: Multi-label block found -- \"" + lastHangingBlock.label + "\" and \"" + myblock.label + "\" @ " + f"{myblock.address:08X}")
                                else:
                                    if verbose:
                                        print("WARNING: Multi-label block found -- \"" + lastHangingBlock.label + "\" and \"" + myblock.label + "\" (Still hanging)")                                    
                                myblock.altBlock = lastHangingBlock
                                lastHangingBlock = None
                                
                            if myblock.address == 0:
                                lastHangingBlock = myblock
                            else:
                                self.contents.append(myblock)
                                self.blockNameMap[myblock.label] = myblock
                                self.blockAddrMap[myblock.address] = myblock 
                                
#                        if myblock.address == 0:
#                            print("DEBUG")
#                        if myblock.label == DBG_testsymname:
#                            print("DEBUG")
                        blockCount += 1
                        if verbose and ((blockCount % 5000) == 0):
                            print("Now @ 0x" + f"{myblock.address:08X}" + " -- " + str(blockCount) + " blocks read...")
                    else:
                        self.contents.append(myline)
                        myline = nextProcessedLine(inHandle)                      
            else:
                self.contents.append(myline)
                myline = nextProcessedLine(inHandle)
        
        #Return next unparsed line
        return myline
    
class NasmUnit:
    def __init__(self):
        self.headerComments = []
        self.exports = []
        self.imports = []
        self.contents = [] #strings or sections
        
        self.symMap = {} #Mapped by name to block
        self.symAddrMap = {}
        
    def newBlock(self, addr):
        for citem in self.contents:
            if isinstance(citem, NasmSec):
                nblock = citem.newBlock(addr)
                if (nblock is not None):
                    self.symMap[nblock.label] = nblock
                    self.symAddrMap[nblock.address] = nblock
                    return nblock
        return None  
        
    def readNasm(self, inHandle, verbose):
        #Header comments
        myline = nextProcessedLine(inHandle)
        while (myline is not None) and myline.startswith(";"):
            self.headerComments.append(myline.strip())
            myline = nextProcessedLine(inHandle)
            
        #Anything preceding sections
        while (myline is not None) and (not myline.startswith("SECTION")):
            if myline and not myline.isspace():
                if myline.startswith("global"):
                    #Export
                    subline = myline[6:].strip()
                    colidx = subline.find(":")
                    if colidx > 0:
                        subline = subline[0:colidx].strip()
                    self.exports.append(subline)
                elif myline.startswith("extern"):
                    #Import
                    subline = myline[6:].strip()
                    scolidx = myline.find(";")
                    commentstr = None
                    if scolidx > 0:
                        subline = myline[6:scolidx].strip()
                        commentstr = myline[scolidx+1:].strip()
                    self.imports.append((subline, commentstr))
            myline = nextProcessedLine(inHandle)
                    
        #Sections
        while (myline is not None):
            mysec = NasmSec()
            myline = mysec.readNasm(inHandle, myline, verbose)
            self.contents.append(mysec)
            
            #Scan new section for symbols
            for citem in mysec.contents:
                if isinstance(citem, NasmBlock):
                    self.symMap[citem.label] = citem
                    self.symAddrMap[citem.address] = citem
                    if citem.altBlock is not None:
                        self.symMap[citem.altBlock.label] = citem.altBlock
                    
def mapSymbolNameReplacements(a_unit, symsByAddr):
    repl_map = {}
    
    #DBG_testsymname="?_003794"
    #DBG_testbool = (DBG_testsymname in a_unit.symMap)
    
    for symName in a_unit.symMap:
        #if symName == DBG_testsymname:
            #print("DEBUG")
        symBlock = a_unit.symMap[symName]
        symAddr = symBlock.address
        if not (symName in a_unit.exports):
            if symAddr in symsByAddr:
                newSymName = symsByAddr[symAddr]
                if not (newSymName == symName):
                    repl_map[symName] = newSymName
            else:
                #Change its name to L_(addr)
                if symAddr > 0:
                    newSymName = "L_" + f"{symAddr:08X}"
                    repl_map[symName] = newSymName
        if symBlock.altBlock is not None:
            altNames = symBlock.getAllLabels()
            acount = 1
            for altName in altNames:
                if not (altName in a_unit.exports):
                    #Change its name to L_(addr)
                    if symAddr > 0:
                        newSymName = "L_" + f"{symAddr:08X}" + "_Alt" + f"{acount:02d}"
                        repl_map[altName] = newSymName
                        acount += 1
                
    #DBG_testbool = (DBG_testsymname in repl_map)
    return repl_map

def replaceSymbolNames(a_unit, repl_map, verbose):
    oldSymMap = a_unit.symMap
    replMapObj = SymReplaceMap()
    if verbose:
        print("Indexing symbol lookups by string length...")
    replMapObj.loadMap(repl_map)
    replMapObj.exports = a_unit.exports
    
    a_unit.symMap = {}
    blockCount = 0
    totalBlocks = len(oldSymMap)
    lastPercRec = 0.0
    percDone = 0.0
    for symName in oldSymMap:
        symBlock = oldSymMap[symName]
        symBlock.replaceSymRefs(replMapObj)
        newName = symBlock.label
        a_unit.symMap[newName] = symBlock
        blockCount += 1
        percDone = (blockCount/totalBlocks) * 100.0
        if verbose and ((percDone - lastPercRec) >= 1):
            print(getdtstr() + " Now @ 0x" + f"{symBlock.address:08X}" + " -- " + str(blockCount) + "/" + str(totalBlocks) + " blocks processed (" + f"{percDone:.4f}" + "%)...")
            lastPercRec = percDone
    return replMapObj
    
def rewriteDataSymbols(a_unit, sym_types):
    #right now, does only strings and floats
    #Use fake instructions "dstr" or "dustr" for strings that needs to be split into real pseudo-instructions (db, dw, or dd) for assembly
    for symName in a_unit.symMap:
        if symName in sym_types:
            symType = sym_types[symName]
            if (symType == "string") or (symType == "TerminatedCString"):
                symBlock = a_unit.symMap[symName]
                symBlock.data2cstr()
            elif (symType == "unicode"):
                symBlock = a_unit.symMap[symName]
                symBlock.data2ustr()  
            elif (symType == "float"):
                symBlock = a_unit.symMap[symName]
                symBlock.data2f32()    
                