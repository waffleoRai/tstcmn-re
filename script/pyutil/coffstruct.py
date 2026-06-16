#!/usr/bin/env python3

import struct

from . import cmnutil as CommonUtil
from . import coffconstant as COFFConst

class COFFDOSHeader:
    def __init__(self):
        self.e_magic = "MZ"
        self.e_cblp = 0
        self.e_cp = 0
        self.e_crlc = 0
        self.e_cparhdr = 0
        self.e_minalloc = 0
        self.e_maxalloc = 0
        self.e_ss = 0
        self.e_sp = 0
        self.e_csum = 0
        self.e_ip = 0
        self.e_cs = 0
        self.e_lfarlc = 0
        self.e_cparhdr = 0
        self.e_ovno = 0
        self.e_oemid = 0
        self.e_oeminfo = 0
        self.e_lfanew = 0
        
        
    def readBin(self, bindat, be, off = 0):
        fstr = ("H" * 30) + "I"
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        #Magic
        mraw = valraw[0]
        self.e_magic = str(chr(mraw & 0xff)) + str(chr((mraw >> 8) & 0xff))
        
        self.e_cblp = valraw[1]
        self.e_cp = valraw[2]
        self.e_crlc = valraw[3]
        self.e_cparhdr = valraw[4]
        self.e_minalloc = valraw[5]
        self.e_maxalloc = valraw[6]
        self.e_ss = valraw[7]
        self.e_sp = valraw[8]
        self.e_csum = valraw[9]
        self.e_ip = valraw[10]
        self.e_cs = valraw[11]
        self.e_lfarlc = valraw[12]
        self.e_cparhdr = valraw[13]
        self.e_ovno = valraw[14]
        self.e_oemid = valraw[19]
        self.e_oeminfo = valraw[20]
        self.e_lfanew = valraw[30]
        return COFFConst.STRUCT_SIZE_DOS_HEADER
        
    def writeBin(self, be):
        outdat = bytearray(COFFConst.STRUCT_SIZE_DOS_HEADER)
        
        pos += encodeUTF8To(outdat, self.e_magic, pos)
        
        #Pack in groups of 4 words
        fstr = "H"*4
        if be:
            fstr = ">" + fstr
            
        struct.pack_into(fstr, outdat, pos, self.e_cblp, self.e_cp, self.e_crlc, self.e_cparhdr)
        pos += 8
        struct.pack_into(fstr, outdat, pos, self.e_minalloc, self.e_maxalloc, self.e_ss, self.e_sp)
        pos += 8
        struct.pack_into(fstr, outdat, pos, self.e_csum, self.e_ip, self.e_cs, self.e_lfarlc)
        pos += 8
        
        fstr = "H"*2
        if be:
            fstr = ">" + fstr
        struct.pack_into(fstr, outdat, pos, self.e_cparhdr, self.e_ovno)
        pos += 4           
        pos += 8
        struct.pack_into(fstr, outdat, pos, self.e_oemid, self.e_oeminfo)
        pos += 20
        
        fstr = "I"
        if be:
            fstr = ">" + fstr  
        struct.pack_into(fstr, outdat, pos, self.e_lfanew)
        
        return outdat
    
class COFFDOSArea:
    def __init__(self):
        self.header = COFFDOSHeader()
        self.program = None
        
class COFFHeaderMain:
    def __init__(self):
        self.machine = 0
        self.secCount = 0
        self.timestamp = 0
        self.symTblOff = 0
        self.symCount = 0
        self.opHeaderSize = 0
        self.characteristics = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = "HHIIIHH"
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.machine = valraw[0]
        self.secCount = valraw[1]
        self.timestamp = valraw[2]
        self.symTblOff = valraw[3]
        self.symCount = valraw[4]
        self.opHeaderSize = valraw[5]
        self.characteristics = valraw[6]
        return COFFConst.STRUCT_SIZE_COFF_MAIN_HEADER
        
    def writeBin(self, be):
        fstr = "HHIIIHH"
        if be:
            fstr = ">" + fstr
            
        outdat = struct.pack(fstr, self.machine, self.secCount, self.timestamp, self.symTblOff, self.symCount, self.opHeaderSize, self.characteristics)
        
        return outdat
    
class COFFOpHeaderCommon:
    def __init__(self):
        self.magic = 0x10b
        self.linkerVerMajor = 0
        self.linkerVerMinor = 0
        self.codeSize = 0
        self.initDataSize = 0
        self.uninitDataSize = 0
        self.entryPoint = 0
        self.codeBase = 0
        self.dataBase = 0
        
    def isPEPlus(self):
        m1 = (self.magic >> 8) & 0xff
        return (m1 == 0x02)
        
    def readBin(self, bindat, be, off = 0):
        fstr = "HBB" + ("I" * 5)
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.magic = valraw[0]
        self.linkerVerMajor = valraw[1]
        self.linkerVerMinor = valraw[2]
        self.codeSize = valraw[3]
        self.initDataSize = valraw[4]
        self.uninitDataSize = valraw[5]
        self.entryPoint = valraw[6]
        self.codeBase = valraw[7]
        
        if not self.isPEPlus():
            fstr = "I"
            if be:
                fstr = ">" + fstr
            valraw = struct.unpack_from(fstr, bindat, offset = (off + 0x18))
            self.dataBase = valraw[0]
            return 28
        return 24
        
    def writeBin(self, be):
        peplus = self.isPEPlus()
        if peplus:
            outdat = bytearray(24)
        else:
            outdat = bytearray(28)
            
        pos = 0
        fstr = "HBB"
        if be:
            fstr = ">" + fstr
            
        struct.pack_into(fstr, outdat, pos, self.magic, self.linkerVerMajor, self.linkerVerMinor)
        pos += 4 
        
        fstr = "I" * 5
        if be:
            fstr = ">" + fstr
        struct.pack_into(fstr, outdat, pos, self.codeSize, self.initDataSize, self.uninitDataSize, self.entryPoint, self.codeBase)
        pos += 20
        
        if not peplus:
            fstr = "I"
            if be:
                fstr = ">" + fstr            
            struct.pack_into(fstr, outdat, pos, self.dataBase)
        
        return outdat
    
class COFFOpHeaderWin:
    def __init__(self):
        self.imageBase = 0
        self.secAlign = 0
        self.fileAlign = 0
        self.osVerMajor = 0
        self.osVerMinor = 0
        self.imgVerMajor = 0
        self.imgVerMinor = 0
        self.subsysVerMajor = 0
        self.subsysVerMinor = 0
        self.win32Ver = 0
        self.imgSize = 0
        self.hdrSize = 0
        self.checksum = 0
        self.subsystem = 0
        
        self.szStackRes = 0
        self.szStackCommit = 0
        self.szHeapRes = 0
        self.szHeapCommit = 0
        
        self.loaderFlags = 0
        self.dataDirEntryCount = 0
        
    def readBin(self, bindat, be, peplus, off = 0):
        if peplus:
            fstr = "QII" + ("H" * 6) + ("I" * 4) + "H" + ("Q" * 4) + "II"
        else:
            fstr = ("I" * 3) + ("H" * 6) + ("I" * 4) + "H" + ("I" * 6)
                
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.imageBase = valraw[0]
        self.secAlign = valraw[1]
        self.fileAlign = valraw[2]
        self.osVerMajor = valraw[3]
        self.osVerMinor = valraw[4]
        self.imgVerMajor = valraw[5]
        self.imgVerMinor = valraw[6]
        self.subsysVerMajor = valraw[7]
        self.subsysVerMinor = valraw[8]
        self.win32Ver = valraw[9]
        self.imgSize = valraw[10]
        self.hdrSize = valraw[11]
        self.checksum = valraw[12]
        self.subsystem = valraw[13]
        self.szStackRes = valraw[14]
        self.szStackCommit = valraw[15]
        self.szHeapRes = valraw[16]
        self.szHeapCommit = valraw[17]
        self.loaderFlags = valraw[18]
        self.dataDirEntryCount = valraw[19]
        
        return struct.calcsize(fstr)
        
    def writeBin(self, be, peplus):
        if peplus:
            fstr = "QII" + ("H" * 6) + ("I" * 4) + "H" + ("Q" * 4) + "II"
        else:
            fstr = ("I" * 3) + ("H" * 6) + ("I" * 4) + "H" + ("I" * 6)
                
        if be:
            fstr = ">" + fstr
            
        #allocSize = struct.calcsize(fstr)
        #outdat = bytearray(allocSize)
        
        wlist = [self.imageBase, self.secAlign, self.fileAlign, self.osVerMajor, self.osVerMinor]
        wlist.extend([self.imgVerMajor, self.imgVerMinor, self.subsysVerMajor, self.subsysVerMinor])
        wlist.extend([self.win32Ver, self.imgSize, self.hdrSize, self.checksum, self.subsystem])
        wlist.extend([self.szStackRes, self.szStackCommit, self.szHeapRes, self.szHeapCommit])
        wlist.extend([self.loaderFlags, self.dataDirEntryCount])
        
        outdat = struct.pack(fstr, wlist)
        return outdat
    
class COFFHeader:
    def __init__(self):
        self.mainHeader = COFFHeaderMain()
        self.opCommon = COFFOpHeaderCommon()
        self.opWin = COFFOpHeaderWin()
        self.opDataDir = [] #DataBlockRef
    
class COFFSectionHeader:
    def __init__(self):
        self.name = None
        self.vsize = 0
        self.vaddr = 0
        self.psize = 0
        self.dataOffset = 0 
        self.relocOffset = 0
        self.lnOffset = 0
        self.relocCount = 0
        self.lnCount = 0
        self.characteristics = 0
        
    def __str__(self):
        return self.name + " (Header)"
    
    def __repr__(self):
        return self.__str__()    
        
    def readBin(self, bindat, be, off = 0):
        fstr = ("I" * 6) + "HHI"
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = (off + 8))
        
        self.vsize = valraw[0]
        self.vaddr = valraw[1]
        self.psize = valraw[2]
        self.dataOffset = valraw[3]
        self.relocOffset = valraw[4]
        self.lnOffset = valraw[5]
        self.relocCount = valraw[6]
        self.lnCount = valraw[7]
        self.characteristics = valraw[8]
        
        self.name = CommonUtil.binToUTF8(bindat, off, 8)
        return COFFConst.STRUCT_SIZE_SEC_HEADER
        
    def writeBin(self, be, peplus):
        fstr = ("I" * 6) + "HHI"
        if be:
            fstr = ">" + fstr
                
        if be:
            fstr = ">" + fstr
            
        allocSize = struct.calcsize(fstr) + 8
        outdat = bytearray(allocSize)
        
        wlist = [self.vsize, self.vaddr, self.psize, self.dataOffset]
        wlist.extend([self.relocOffset, self.lnOffset, self.relocCount, self.lnCount, self.characteristics])
        
        CommonUtil.encodeUTF8To(outdat, self.name, 0, 8)
        struct.pack_into(fstr, outdat, 8, self.codeSize, self.initDataSize, self.uninitDataSize, self.entryPoint, self.codeBase)
        return outdat

class COFFExportEntry:
    def __init__(self):
        self.symRVA = 0
        self.fwdRVA = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = "II"
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)   
        self.symRVA = valraw[0]
        self.fwdRVA = valraw[1]
        return 8
        
    def writeBin(self, be):
        fstr = "II"
        if be:
            fstr = ">" + fstr
        return struct.pack(fstr, self.symRVA, self.fwdRVA)
             
   
class COFFExportDirHeader:
    def __init__(self):
        self.exportFlags = 0
        self.timestamp = 0
        self.verMajor = 0
        self.verMinor = 0
        self.nameRVA = 0
        self.ordinalBase = 0
        self.addressTableEntries = 0
        self.nameTableEntries = 0
        self.addressTableRVA = 0
        self.nameTableRVA = 0
        self.ordinalTableRVA = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = "IIHH" + ("I" * 7)
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.exportFlags = valraw[0]
        self.timestamp = valraw[1]
        self.verMajor = valraw[2]
        self.verMinor = valraw[3]
        self.nameRVA = valraw[4]
        self.ordinalBase = valraw[5]
        self.addressTableEntries = valraw[6]
        self.nameTableEntries = valraw[7]
        self.addressTableRVA = valraw[8]
        self.nameTableRVA = valraw[9]
        self.ordinalTableRVA = valraw[10]
        return 40
        
    def writeBin(self, be):
        fstr = "IIHH" + ("I" * 7)
        if be:
            fstr = ">" + fstr
            
        wlist = [self.exportFlags, self.timestamp, self.verMajor, self.verMinor]
        wlist.extend([self.nameRVA, self.ordinalBase, self.addressTableEntries, self.nameTableEntries])
        wlist.extend([self.addressTableRVA, self.nameTableRVA, self.ordinalTableRVA])
            
        return struct.pack(fstr, wlist)

class COFFImportLUTEntry:
    def __init__(self):
        self.sizeBits = 32 #Metadata
        self.rawValue = 0
        
        self.hintIdx = 0
        self.hintString = None
        
    def isPointer(self):
        mask = 1 << (self.sizeBits - 1)
        if (self.rawValue & mask) != 0:
            return False
        return True
    
    def __str__(self):
        if self.isPointer():
            if self.hintString and (self.hintString is not None):
                if self.hintIdx >= 0:
                    return "[" + f"{self.hintIdx:04X}" + "] " + self.hintString
                else:
                    return self.hintString
            else:
                if self.hintIdx >= 0:
                    return "[" + f"{self.hintIdx:04X}" + "] " + f"{self.rawValue:08X}"
                else:
                    return f"{self.rawValue:08X}"
        else:
            return "Ordinal " + self.rawValue          
    
    def __repr__(self):
        return self.__str__()    
    
    
class COFFImportDirEntry: #One per import DLL. End of table indicated by all-null record
    def __init__(self):
        self.lutRVA = 0
        self.timestamp = 0
        self.fwdChainHead = 0
        self.nameRVA = 0
        self.iatRVA = 0
        
        #Linked Later
        self.name = None
        self.LUT = [] #COFFImportLUTEntry
        
    def __str__(self):
        if self.name and self.name is not None:
            return "[IMPORT] " + self.name
        return "[IMPORT] " + f"{self.nameRVA:08X}"
    
    def __repr__(self):
        return self.__str__()
    
    def isEmpty(self):
        if self.lutRVA != 0:
            return False
        if self.timestamp != 0:
            return False
        if self.fwdChainHead != 0:
            return False
        if self.nameRVA != 0:
            return False
        if self.iatRVA != 0:
            return False        
        return True
        
    def readBin(self, bindat, be, off = 0):
        fstr = ("I" * 5)
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.lutRVA = valraw[0]
        self.timestamp = valraw[1]
        self.fwdChainHead = valraw[2]
        self.nameRVA = valraw[3]
        self.iatRVA = valraw[4]
        return COFFConst.STRUCT_SIZE_IMPORT_DIR_ENTRY
        
    def writeBin(self, be):
        fstr = ("I" * 5)
        if be:
            fstr = ">" + fstr
            
        wlist = [self.lutRVA, self.timestamp, self.fwdChainHead, self.nameRVA, self.iatRVA]
        return struct.pack(fstr, wlist)
    
class COFFResourceDirHeader:
    def __init__(self):
        self.characteristics = 0
        self.timestamp = 0
        self.verMajor = 0
        self.verMinor = 0
        self.nameEntryCount = 0
        self.idEntryCount = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = "IIHHHH"
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.characteristics = valraw[0]
        self.timestamp = valraw[1]
        self.verMajor = valraw[2]
        self.verMinor = valraw[3]
        self.nameEntryCount = valraw[4]
        self.idEntryCount = valraw[5]
        return 16
        
    def writeBin(self, be):
        fstr = "IIHHHH"
        if be:
            fstr = ">" + fstr
            
        wlist = [self.characteristics, self.timestamp, self.verMajor, self.verMinor, self.nameEntryCount, self.idEntryCount]
        return struct.pack(fstr, wlist) 
    
class COFFResourceDirEntry:
    def __init__(self):
        self.name_id = 0
        self.dataLoc = 0
        
        self.myPos = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = "II"
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.name_id = valraw[0]
        self.dataLoc = valraw[1]
        return 8
        
    def writeBin(self, be):
        fstr = "II"
        if be:
            fstr = ">" + fstr
            
        return struct.pack(fstr, self.name_id, self.dataLoc) 
    
class COFFResourceDataEntry:
    def __init__(self):
        self.dataRVA = 0
        self.size = 0
        self.codepage = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = "III"
        if be:
            fstr = ">" + fstr
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.dataRVA = valraw[0]
        self.size = valraw[1]
        self.codepage = valraw[2]
        #There's a last dw that's reserved
        return 16
        
    def writeBin(self, be):
        fstr = "IIII"
        if be:
            fstr = ">" + fstr
            
        return struct.pack(fstr, self.dataRVA, self.size, self.codepage, 0)
    
class COFFSection:
    def __init__(self):
        self.header =  COFFSectionHeader()
        self.dataBlock = None #SimpleFileRef
        
    def __str__(self):
        return self.header.name
    
    def __repr__(self):
        return self.__str__()     
        
    def rvaInSection(self, rva):
        if rva < self.header.vaddr:
            return False
        if rva >= (self.header.vaddr + self.header.vsize):
            return False        
        return True
    
class COFFSymbolEntry:
    def __init__(self):
        self.shortName = None
        self.nameTableOff = 0
        self.value = 0
        self.sectionNo = 0
        self.type = 0
        self.storageClass = 0
        self.auxCount = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = CommonUtil.adjPackFmtStringByteOrder("IIIhHBB", be)
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.value = valraw[2]
        self.sectionNo = valraw[3]
        self.type = valraw[4]
        self.storageClass = valraw[5]
        self.auxCount = valraw[6]
        
        if valraw[0] == 0:
            self.nameTableOff = valraw[1]
        else:
            self.shortName = CommonUtil.binToUTF8(bindat, off, 8)
        
        return COFFConst.STRUCT_SIZE_SYMTBL_ENTRY
        
    def writeBin(self, be):
        fstr = CommonUtil.adjPackFmtStringByteOrder("IhHBB", be) 
        outdat = bytearray(COFFConst.STRUCT_SIZE_SYMTBL_ENTRY)
        
        if self.shortName is not None:
            CommonUtil.encodeUTF8To(outdat, self.shortName, 0, 8)
        else:
            fstr2 = CommonUtil.adjPackFmtStringByteOrder("II", be) 
            struct.pack_into(fstr2, outdat, 0, 0, self.nameTableOff) 
            
        struct.pack_into(fstr, outdat, 8, self.value, self.sectionNo, self.type, self.storageClass, self.auxCount)        
        return outdat
    
class COFFSymbolFuncDefAuxEntry:
    def __init__(self):
        self.tagIndex = 0
        self.totalSize = 0
        self.lnPtr = 0
        self.nextFunc = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = CommonUtil.adjPackFmtStringByteOrder("IIII", be) 
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.tagIndex = valraw[0]
        self.totalSize = valraw[1]
        self.lnPtr = valraw[2]
        self.nextFunc = valraw[3]

        return COFFConst.STRUCT_SIZE_SYMTBL_ENTRY
        
    def writeBin(self, be):
        fstr = CommonUtil.adjPackFmtStringByteOrder("IIIIH", be) 
        return struct.pack(fstr, self.tagIndex, self.totalSize, self.lnPtr, self.nextFunc, 0)
    
class COFFSymbolbfefAuxEntry:
    def __init__(self):
        self.lineNo = 0
        self.nextFunc = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = CommonUtil.adjPackFmtStringByteOrder("IHHII", be) 
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.lineNo = valraw[1]
        self.nextFunc = valraw[4]

        return COFFConst.STRUCT_SIZE_SYMTBL_ENTRY
        
    def writeBin(self, be):
        fstr = CommonUtil.adjPackFmtStringByteOrder("IHHIIH", be) 
        return struct.pack(fstr, 0, self.lineNo, 0, 0, self.nextFunc, 0)
    
class COFFSymbolWeakExtAuxEntry:
    def __init__(self):
        self.tagIndex = 0
        self.characteristics = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = CommonUtil.adjPackFmtStringByteOrder("II", be) 
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.tagIndex = valraw[0]
        self.characteristics = valraw[1]

        return COFFConst.STRUCT_SIZE_SYMTBL_ENTRY
        
    def writeBin(self, be):
        fstr = CommonUtil.adjPackFmtStringByteOrder("IIIIH", be) 
        return struct.pack(fstr, self.tagIndex, self.characteristics, 0, 0, 0)
    
class COFFSymbolFileAuxEntry:
    def __init__(self):
        self.fileName = None
        
    def readBin(self, bindat, be, off = 0):
        self.fileName = CommonUtil.binToUTF8(bindat, off, COFFConst.STRUCT_SIZE_SYMTBL_ENTRY)
        return COFFConst.STRUCT_SIZE_SYMTBL_ENTRY
        
    def writeBin(self, be):
        outdat = bytearray(COFFConst.STRUCT_SIZE_SYMTBL_ENTRY)
        CommonUtil.encodeUTF8To(outdat, self.fileName, 0, COFFConst.STRUCT_SIZE_SYMTBL_ENTRY)
        return outdat
        
class COFFSymbolSecDefAuxEntry:
    def __init__(self):
        self.length = 0
        self.relocCount = 0
        self.lnCount = 0
        self.checksum = 0
        self.secNo = 0
        self.comdatSel = 0
        
    def readBin(self, bindat, be, off = 0):
        fstr = CommonUtil.adjPackFmtStringByteOrder("IHHIHB", be)  
        valraw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.length = valraw[0]
        self.relocCount = valraw[1]
        self.lnCount = valraw[2]
        self.checksum = valraw[3]
        self.secNo = valraw[4]
        self.comdatSel = valraw[5]

        return COFFConst.STRUCT_SIZE_SYMTBL_ENTRY
        
    def writeBin(self, be):
        fstr = CommonUtil.adjPackFmtStringByteOrder("IHHIHBBH", be)       
        wlist = [self.length, self.relocCount, self.lnCount, self.checksum]
        wlist.extend([self.secNo, self.comdatSel, 0, 0])        
        return struct.pack(fstr, wlist)
    
class COFFExportTable:
    def __init__(self):
        self.header = COFFExportDirHeader()
        self.addrTable = [] #COFFExportEntry
        self.nameInfoTable = [] #RVAs
        self.ordinalTable = []
        
        self.nameTable = [] #Actual strings
        
    def readBin(self, bindat, startRVA, be = False, off = 0):
        self.header.readBin(bindat, be, off)
        pos = (self.header.addressTableRVA - startRVA) + off
        ct = self.header.addressTableEntries
        for i in range(ct):
            entry = COFFExportEntry()
            pos += entry.readBin(bindat, be, pos)
            self.addrTable.append(entry)
            
        pos = (self.header.nameTableRVA - startRVA) + off
        ct = self.header.nameTableEntries
        fstr = CommonUtil.adjPackFmtStringByteOrder("I", be)
        for i in range(ct):
            nraw = struct.unpack_from(fstr, bindat, pos)
            pos += 4
            self.nameInfoTable.append(nraw[0])
            
        pos = (self.header.ordinalTableRVA - startRVA) + off
        fstr = CommonUtil.adjPackFmtStringByteOrder("H", be)
        for i in range(ct):
            nraw = struct.unpack_from(fstr, bindat, pos)
            pos += 2
            self.ordinalTable.append(nraw[0])
            
        #Read in actual strings
        binlen = len(bindat)
        for ninfo in self.nameInfoTable:
            pos = (ninfo - startRVA) + off
            if (pos >= 0) and (pos < binlen):
                s = CommonUtil.binToUTF8(bindat, pos)
            else:
                s = ""
            self.nameTable.append(s)
            
class COFFImportTable:
    def __init__(self):
        self.ptrBits = 32
        self.libEntries = [] #COFFImportDirEntry
        
    def readBin(self, bindat, startRVA, be = False, off = 0):
        #Read raw lib entries...
        #lutptrList = []
        pos = off
        identry = COFFImportDirEntry()
        pos += identry.readBin(bindat, be, pos)
        while not identry.isEmpty():
            npos = (identry.nameRVA - startRVA) + off
            if (npos >= 0) and (npos < len(bindat)):
                identry.name = CommonUtil.binToUTF8(bindat, npos)
            self.libEntries.append(identry)
            
            #lutptrList.append(identry.lutRVA)
            identry = COFFImportDirEntry()
            pos += identry.readBin(bindat, be, pos)
            
        #Assuming lib-speicific LUTs are also null terminated?
        fstr = CommonUtil.adjPackFmtStringByteOrder("I", be)
        for identry in self.libEntries:
            pos = (identry.lutRVA - startRVA) + off
            upraw = struct.unpack_from(fstr, bindat, pos)
            pos += 4
            dw = upraw[0]
            while (dw != 0):
                lutentry = COFFImportLUTEntry()
                lutentry.sizeBits = self.ptrBits
                lutentry.rawValue = dw
                if lutentry.isPointer():
                    hpos = (lutentry.rawValue - startRVA) + off
                    if (hpos >= 0) and (hpos < len(bindat)):
                        fstr2 = CommonUtil.adjPackFmtStringByteOrder("h", be)
                        hraw = struct.unpack_from(fstr2, bindat, hpos)
                        lutentry.hintIdx = hraw[0]
                        lutentry.hintString = CommonUtil.binToUTF8(bindat, hpos+2)                    
                
                identry.LUT.append(lutentry)
                
                upraw = struct.unpack_from(fstr, bindat, pos)
                pos += 4
                dw = upraw[0]
                
class COFFBaseRelocEntry:
    def __init__(self):
        self.relocType = COFFConst.IMAGE_REL_BASED_ABSOLUTE
        self.offset = 0
        
    def __str__(self):
        return "RELOC @ " + f"{self.offset:03X}"
    
    def __repr__(self):
        return self.__str__()
    
    def readBin(self, bindat, be, off = 0):
        fstr = CommonUtil.adjPackFmtStringByteOrder("H", be) 
        traw = struct.unpack_from(fstr, bindat, offset = off)
        
        vraw = traw[0]
        self.offset = vraw & 0xFFF
        self.relocType = (vraw >> 12) & 0xF

        return 2
        
    def writeBin(self, be):
        vraw = ((self.relocType & 0xF) << 12) | (self.offset & 0xFFF)
        fstr = CommonUtil.adjPackFmtStringByteOrder("H", be) 
        return struct.pack(fstr, vraw)
    
class COFFBaseRelocBlock:
    def __init__(self):
        self.pageRVA = 0
        self.blockSize = 0
        self.entries = [] #COFFBaseRelocEntry
        
    def __str__(self):
        return "RELOC BLOCK @ " + f"{self.pageRVA:08X}"
    
    def __repr__(self):
        return self.__str__()
    
    def readBin(self, bindat, be, off = 0):
        fstr = CommonUtil.adjPackFmtStringByteOrder("II", be) 
        traw = struct.unpack_from(fstr, bindat, offset = off)
        
        self.pageRVA = traw[0]
        self.blockSize = traw[1]
        ecount = (self.blockSize - 8) >> 1
        pos = off + 8
        
        for i in range(ecount):
            entry = COFFBaseRelocEntry()
            pos += entry.readBin(bindat, be, pos)
            self.entries.append(entry)

        return self.blockSize
        
    def writeBin(self, be):
        vraw = ((self.relocType & 0xF) << 12) | (self.offset & 0xFFF)
        fstr = CommonUtil.adjPackFmtStringByteOrder("H", be) 
        return struct.pack(fstr, vraw)
    
class COFFResourceNode:
    def __init__(self):
        self.treeLevel = -1
        self.parent = None
        
        self.nodeString = None #After parsing
        self.nodeId = -1 #After parsing
        
        #If directory...
        self.dirHeader = COFFResourceDirHeader()
        self.nameEntries = [] #COFFResourceDirEntry
        self.idEntries = [] #COFFResourceDirEntry
        self.children = [] #COFFResourceNode (After parsing)
        
        #If file...
        self.dataEntry = None #COFFResourceDataEntry()
        self.dataNode = None #SimpleFileRef (After parsing)
        
        #Parsing util
        self.rootOffset = 0
        self.myOffset = 0
        
    def __str__(self):
        if self.nodeString is not None:
            return "[RsrcNode] " + self.nodeString
        if self.nodeId >= 0:
            return "[RsrcNode] Id = 0x" + f"{self.nodeId:X}"
        if self.parent is None:
            return "[RsrcNode] {ROOT}"
        if self.dataEntry is not None:
            return "[RsrcNode] {Untagged Leaf}"
        if self.children:
            return "[RsrcNode] {Untagged Dir}"
        return "[RsrcNode] {unprocessed}"
    
    def __repr__(self):
        return self.__str__()
    
    def getAllLeaves(self):
        if self.dataEntry is not None:
            return [self]
        llist = []
        for cnode in self.children:
            clist = cnode.getAllLeaves()
            if clist:
                llist.extend(clist)
        return llist
        
    def readDatBin(self, parentNode, bindat, be = False, off = 0):
        self.parent = parentNode
        if self.parent is not None:
            self.treeLevel = self.parent.treeLevel + 1
            self.rootOffset = self.parent.rootOffset
        else:
            self.treeLevel = 0
            self.rootOffset = off
        self.myOffset = off        
        
        self.dataEntry = COFFResourceDataEntry()
        self.dataEntry.readBin(bindat, be, off)
        self.dataNode = CommonUtil.SimpleFileRef()
        self.dataNode.address = self.dataEntry.dataRVA
        self.dataNode.size = self.dataEntry.size
        #Offset and path have to be added later
        
    def readDirBin(self, parentNode, bindat, be = False, off = 0):
        self.parent = parentNode
        if self.parent is not None:
            self.treeLevel = self.parent.treeLevel + 1
            self.rootOffset = self.parent.rootOffset
        else:
            self.treeLevel = 0
            self.rootOffset = off
        self.myOffset = off
        
        pos = off
        pos += self.dirHeader.readBin(bindat, be, pos)
        if self.dirHeader.nameEntryCount > 0:
            for i in range(self.dirHeader.nameEntryCount):
                dentry = COFFResourceDirEntry()
                dentry.myPos = pos
                pos += dentry.readBin(bindat, be, pos)
                self.nameEntries.append(dentry)
                
        if self.dirHeader.idEntryCount > 0:
            for i in range(self.dirHeader.idEntryCount):
                dentry = COFFResourceDirEntry()
                dentry.myPos = pos
                pos += dentry.readBin(bindat, be, pos)
                self.idEntries.append(dentry)
    
        mask = 1 << 31
        if self.nameEntries:
            for dentry in self.nameEntries:
                cnode = COFFResourceNode()
                if (dentry.dataLoc & mask) != 0:
                    doff = self.rootOffset + (dentry.dataLoc & ~mask)
                    cnode.readDirBin(self, bindat, be, doff)
                else:
                    doff = self.rootOffset + dentry.dataLoc
                    cnode.readDatBin(self, bindat, be, doff)
                    
                if (dentry.name_id & mask) != 0:
                    noff = self.rootOffset + (dentry.name_id & ~mask)
                    cnode.nodeString = CommonUtil.binToUTF16VLS(bindat, noff, be)
                else:
                    noff = self.rootOffset + dentry.name_id
                    cnode.nodeString = CommonUtil.binToUTF8(bindat, noff)
                self.children.append(cnode)
                    
        if self.idEntries:
            for dentry in self.idEntries:
                cnode = COFFResourceNode()
                if (dentry.dataLoc & mask) != 0:
                    doff = self.rootOffset + (dentry.dataLoc & ~mask)
                    cnode.readDirBin(self, bindat, be, doff)
                else:
                    doff = self.rootOffset + dentry.dataLoc
                    cnode.readDatBin(self, bindat, be, doff)
                    
                cnode.nodeId = dentry.name_id
                self.children.append(cnode)        