#!/usr/bin/env python3

import struct

from . import cmnutil as CommonUtil
from . import elfconstant as ELFConst

class ELFHeader:
    def __init__(self):
        self.ptrSizeEnum = 0
        self.byteOrderEnum = 0
        self.elfFmtVer = 0
        self.osabi = 0
        self.abiVer = 0
        self.objType = 0
        self.targetArch = 0
        self.version = 0
        
        self.entryPoint = 0
        self.phOffset = 0
        self.shOffset = 0
        
        self.flags = 0
        self.headerSize = 0
        self.phEntrySize = 0
        self.phEntryCount = 0
        self.shEntrySize = 0
        self.shEntryCount = 0   
        self.shstrtabIndex = -1
    
    def readBin(self, bindat, off = 0):
        magicsub = bindat[off:(off+4)]
        if magicsub != b'\x7f\x45\x4c\x46':
            return 0
        
        fstr = ("B" * 5) 
        traw = struct.unpack_from(fstr, bindat, offset = (off + 4))
        
        self.ptrSizeEnum = traw[0]
        self.byteOrderEnum = traw[1]
        self.elfFmtVer = traw[2]
        self.osabi = traw[3]
        self.abiVer = traw[4]
        
        isbe = (self.byteOrderEnum == ELFConst.ELF_BYTEORDER_BIG)
        is64 = (self.ptrSizeEnum == ELFConst.ELF_PTRTYPE_64)
        
        pos = off + 16
        fstr = "HHI"
        if is64:
            fstr += ("Q" * 3)
        else:
            fstr += ("I" * 3)
        
        fstr += "I"
        fstr += ("H" * 6)
        fstr = CommonUtil.adjPackFmtStringByteOrder(fstr, isbe)
        traw = struct.unpack_from(fstr, bindat, offset = pos)
        
        self.objType = traw[0]
        self.targetArch = traw[1]
        self.version = traw[2]
        self.entryPoint = traw[3]
        self.phOffset = traw[4]
        self.shOffset = traw[5]
        self.flags = traw[6]
        self.headerSize = traw[7]
        self.phEntrySize = traw[8]
        self.phEntryCount = traw[9]
        self.shEntrySize = traw[10]
        self.shEntryCount = traw[11]
        self.shstrtabIndex = traw[12]    

        return self.headerSize
        
    def writeBin(self):
        isbe = (self.byteOrderEnum == ELFConst.ELF_BYTEORDER_BIG)
        is64 = (self.ptrSizeEnum == ELFConst.ELF_PTRTYPE_64)
        
        fstr = ("B" * 10) + "HI" + "HHI"
        if is64:
            fstr += ("Q" * 3)
        else:
            fstr += ("I" * 3)
        fstr += "I" + ("H" * 6)
        fstr = CommonUtil.adjPackFmtStringByteOrder(fstr, be) 
        
        hdrSize = struct.calcsize(fstr)
        self.headerSize = hdrSize
        
        wlist = [b'\x7f', b'\x45', b'\x4c', b'\x46']
        wlist.extend([self.ptrSizeEnum, self.byteOrderEnum, self.elfFmtVer, self.osabi, self.abiVer])
        wlist.extend([self.objType, self.targetArch, self.version, self.entryPoint, self.phOffset, self.shOffset])
        wlist.extend([self.flags, self.headerSize, self.phEntrySize, self.phEntryCount])
        wlist.extend([self.shEntrySize, self.shEntryCount, self.shstrtabIndex])
        
        return struct.pack(fstr, wlist)
    
class ELFProgramHeader:
    def __init__(self):
        self.segType = 0
        self.segFlags = 0
        self.dataOffset = 0
        self.vaddr = 0
        self.paddr = 0
        self.size = 0
        self.vsize = 0
        self.alignment = 0
        
    def readBin(self, bindat, be = False, is64 = False, off = 0):
        if is64:
            fstr = CommonUtil.adjPackFmtStringByteOrder("II" + ("Q" * 6), be) 
        else:
            fstr = CommonUtil.adjPackFmtStringByteOrder(("I" * 8), be)  
            
        traw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.segType = traw[0]
        
        if is64:
            self.segFlags = traw[1]
            self.dataOffset = traw[2]
            self.vaddr = traw[3]
            self.paddr = traw[4]
            self.size = traw[5]
            self.vsize = traw[6]
            self.alignment = traw[7]
        else:
            self.dataOffset = traw[1]
            self.vaddr = traw[2]
            self.paddr = traw[3]
            self.size = traw[4]
            self.vsize = traw[5]
            self.segFlags = traw[6]
            self.alignment = traw[7]
            
        return struct.calcsize(fstr)
    
    def writeBin(self, be = False, is64 = False, off = 0):
        if is64:
            fstr = CommonUtil.adjPackFmtStringByteOrder("II" + ("Q" * 6), be) 
        else:
            fstr = CommonUtil.adjPackFmtStringByteOrder(("I" * 8), be)
            
        wlist = [self.segType]
        
        if is64:
            wlist.extend([self.segFlags, self.dataOffset, self.vaddr, self.paddr])
            wlist.extend([self.size, self.vsize, self.alignment])
        else:
            wlist.extend([self.dataOffset, self.vaddr, self.paddr, self.size])
            wlist.extend([self.vsize, self.segFlags, self.alignment]) 
            
        return struct.pack(fstr, wlist)
    
class ELFSectionHeader:
    def __init__(self):
        self.secName = None #Fill in later in parsing
        
        self.secNameOffset = 0
        self.secType = 0
        self.secFlags = 0
        self.vaddr = 0
        self.dataOffset = 0
        self.size = 0
        self.linkedSecIdx = 0
        self.misc = 0
        self.alignment = 0
        self.entrySize = 0
        
    def __str__(self):
        if self.secName is not None:
            return self.secName + " (Header)"
        return "SECTION @ " + f"{self.vaddr:08X} (Header)"
    
    def __repr__(self):
        return self.__str__()        
        
    def readBin(self, bindat, be = False, is64 = False, off = 0):
        if is64:
            fstr = CommonUtil.adjPackFmtStringByteOrder("IIQQQQIIQQ", be) 
        else:
            fstr = CommonUtil.adjPackFmtStringByteOrder(("I" * 10), be)  
            
        traw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.secNameOffset = traw[0]
        self.secType = traw[1]
        self.secFlags = traw[2]
        self.vaddr = traw[3]
        self.dataOffset = traw[4]
        self.size = traw[5]
        self.linkedSecIdx = traw[6]
        self.misc = traw[7]
        self.alignment = traw[8]
        self.entrySize = traw[9]
        
        return struct.calcsize(fstr)
    
    def writeBin(self, be = False, is64 = False, off = 0):
        if is64:
            fstr = CommonUtil.adjPackFmtStringByteOrder("IIQQQQIIQQ", be) 
        else:
            fstr = CommonUtil.adjPackFmtStringByteOrder(("I" * 10), be)  
        
        wlist = [self.secNameOffset, self.secType, self.secFlags]
        wlist.extend([self.vaddr, self.dataOffset, self.size, self.linkedSecIdx, self.misc, self.alignment, self.entrySize])

        return struct.pack(fstr, wlist)

class ELFSection:
    def __init__(self):
        self.header = ELFSectionHeader()
        self.dataBlock = None
        
    def __str__(self):
        if self.header.secName is not None:
            return self.header.secName
        return "SECTION @ " + f"{self.header.vaddr:08X}"
    
    def __repr__(self):
        return self.__str__()
    
class ELFSymbol:
    def __init__(self):
        self.symName = None
        
        self.nameOffset = 0
        self.value = 0
        self.size = 0
        self.binding = 0
        self.symType = 0
        self.visibility = 0
        self.secId = 0
        
    def __str__(self):
        if self.symName and (self.symName is not None):
            return self.symName
        return "SYMBOL @ " + f"{self.value:08X}"
    
    def __repr__(self):
        return self.__str__()
    
    def readBin(self, bindat, be = False, is64 = False, off = 0):
        if is64:
            fstr = CommonUtil.adjPackFmtStringByteOrder("IBBHQQ", be) 
        else:
            fstr = CommonUtil.adjPackFmtStringByteOrder("IIIBBH", be)  
            
        traw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.nameOffset = traw[0]
        
        if is64:
            nraw = traw[1]
            self.binding = (nraw >> 4) & 0xf
            self.symType = nraw & 0xf
            
            self.visibility = traw[2]
            self.secId = traw[3]
            self.value = traw[4]
            self.size = traw[5]
        else:
            self.value = traw[1]
            self.size = traw[2]  
            
            nraw = traw[3]
            self.binding = (nraw >> 4) & 0xf
            self.symType = nraw & 0xf
            
            self.visibility = traw[4]
            self.secId = traw[5]
                  
        
        return struct.calcsize(fstr)
    
    def writeBin(self, be = False, is64 = False, off = 0):
        if is64:
            fstr = CommonUtil.adjPackFmtStringByteOrder("IBBHQQ", be) 
        else:
            fstr = CommonUtil.adjPackFmtStringByteOrder("IIIBBH", be) 
            
        infoRaw = ((self.binding & 0xf) << 4) | (self.symType & 0xf)
        
        wlist = [self.nameOffset]

        if is64:
            wlist.extend([infoRaw, self.visibility, self.secId, self.value, self.size])
        else:
            wlist.extend([self.value, self.size, infoRaw, self.visibility, self.secId])       

        return struct.pack(fstr, wlist)   
    
class ELFRelocEntry:
    def __init__(self):
        self.addr = 0
        self.symbol = 0
        self.relocType = 0
        self.addend = 0
        
    def __str__(self):
        return "RELOC @ " + f"{self.addr:08X}"
    
    def __repr__(self):
        return self.__str__()
    
    def readBin(self, bindat, rela = False, be = False, is64 = False, off = 0):
        if is64:
            fstr = CommonUtil.adjPackFmtStringByteOrder("QQ", be)
            if rela:
                fstr += "q"
        else:
            fstr = CommonUtil.adjPackFmtStringByteOrder("II", be)
            if rela:
                fstr += "i"
                
        traw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.addr = traw[0]
        iraw = traw[1]
        if rela:
            self.addend = traw[2]
            
        if is64:
            self.symbol = (iraw >> 32) & 0xffffffff
            self.type = iraw & 0xffffffff
        else:
            self.symbol = (iraw >> 8) & 0xffffff
            self.type = iraw & 0xff
            
        return struct.calcsize(fstr)
            
    def writeBin(self, rela = False, be = False, is64 = False, off = 0):
        if is64:
            fstr = CommonUtil.adjPackFmtStringByteOrder("QQ", be)
            if rela:
                fstr += "q"
        else:
            fstr = CommonUtil.adjPackFmtStringByteOrder("II", be)
            if rela:
                fstr += "i"

        wlist = [self.addr]

        if is64:
            iraw = (self.symbol << 32) | (self.type & 0xffffffff)
        else:
            iraw = ((self.symbol & 0xffffff) << 8) | (self.type & 0xff)
    
        wlist.append(iraw)
        if rela:
            wlist.append(self.addend)

        return struct.pack(fstr, wlist)     