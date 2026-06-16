#!/usr/bin/env python3

import gc

from . import elfstruct as ELFStruct
from . import cmnutil as CommonUtil
from . import elfconstant as ELFConst

class ELFObject:
    def __init__(self):
        self.filepath = None
        
        self.header = ELFStruct.ELFHeader()
        self.programTable = [] #ELFProgramHeader
        self.sectionTable = [] #ELFSection
        
        self.sectionsByName = {}
        self.symbolTable = [] #In order
        self.symbolsByName = {}
        self.relocTables = {} #Mapped to associated section name
      
    def is64Bit(self):
        return (self.header.ptrSizeEnum == ELFConst.ELF_PTRTYPE_64)
    
    def isBigEndian(self):
        return (self.header.byteOrderEnum == ELFConst.ELF_BYTEORDER_BIG)
    
    def getSection(self, secName):
        if secName in self.sectionsByName:
            sec = self.sectionsByName[secName]
            return sec
        return None
    
    def getStaticSymTableSection(self):
        return self.getSection(".symtab")       
    
    def finishParse(self):
        isbe = self.isBigEndian()
        is64 = self.is64Bit()        
        
        #First, name sections.
        if self.sectionTable:
            snsidx = self.header.shstrtabIndex
            if snsidx >= 0:
                snsec = self.sectionTable[snsidx]
                bindat = snsec.dataBlock.loadData()
                for sec in self.sectionTable:
                    npos = sec.header.secNameOffset
                    sec.header.secName = CommonUtil.binToUTF8(bindat, npos)
                    self.sectionsByName[sec.header.secName] = sec
                    #s = sec.header.secName
                    #print(s)
                del sec, snsec, bindat, npos
            del snsidx
            gc.collect()
                
        #Symbol table, if present
        symSec = self.getSection(".symtab")
        if symSec is not None:
            strtblSec = self.getSection(".strtab")
            if symSec.dataBlock is not None:
                symtab_dat = symSec.dataBlock.loadData()
                strtab_dat = None
                if strtblSec is not None:
                    if strtblSec.dataBlock is not None:
                        strtab_dat = strtblSec.dataBlock.loadData()
                pos = 0
                slen = symSec.header.size
                while (pos < slen):
                    sym = ELFStruct.ELFSymbol()
                    pos += sym.readBin(symtab_dat, isbe, is64, pos)
                    if strtab_dat is not None:
                        noff = sym.nameOffset
                        if (noff >= 0) and (noff < len(strtab_dat)):
                            sym.symName = CommonUtil.binToUTF8(strtab_dat, noff)
                    self.symbolTable.append(sym)
                    if (sym.symName is not None) and sym.symName:
                        self.symbolsByName[sym.symName] = sym
                del sym, pos, slen, symtab_dat, strtab_dat, noff
            del strtblSec
        del symSec
        gc.collect()
        
        #Relocations, if present
        for secName in self.sectionsByName:
            if secName.startswith(".rel"):
                #Find partner
                is_rela = False
                if secName.startswith(".rela"):
                    psecname = secName[5:]
                    is_rela = True
                else:
                    psecname = secName[4:]
                    
                if psecname in self.sectionsByName:
                    relsec = self.sectionsByName[secName]
                    if relsec.dataBlock is not None:
                        rtbl = []
                        relsec_data = relsec.dataBlock.loadData()
                        slen = len(relsec_data)
                        pos = 0
                        while (pos < slen):
                            re = ELFStruct.ELFRelocEntry()
                            pos += re.readBin(relsec_data, is_rela, isbe, is64, pos)
                            rtbl.append(re)
                        if rtbl:
                            self.relocTables[psecname] = rtbl
        
    def readELFFile(self, filepath):
        self.filepath = filepath
        with open(filepath, "rb") as inHandle:
            bindat = inHandle.read(0x40)
            pos = self.header.readBin(bindat)
            
            if pos == 0:
                #Invalid
                return False
            
            #Read program header table
            isbe = self.isBigEndian()
            is64 = self.is64Bit()
            eCount = self.header.phEntryCount
            eSize = self.header.phEntrySize
            if eCount > 0:
                inHandle.seek(self.header.phOffset)
                for i in range(eCount):
                    bindat = inHandle.read(eSize)
                    pe = ELFStruct.ELFProgramHeader()
                    pe.readBin(bindat, isbe, is64, 0)
                    self.programTable.append(pe)
            
            #Read section header table
            eCount = self.header.shEntryCount
            eSize = self.header.shEntrySize
            if eCount > 0:
                inHandle.seek(self.header.shOffset)
                for i in range(eCount):
                    sec = ELFStruct.ELFSection() 
                    bindat = inHandle.read(eSize)
                    sec.header.readBin(bindat, isbe, is64, 0)
                    #Only fill out datablock if there is data in file!
                    if (sec.header.secType != ELFConst.ELF_SHT_NOBITS) and (sec.header.size > 0):
                        sec.dataBlock = CommonUtil.SimpleFileRef()
                        sec.dataBlock.filePath = self.filepath
                        sec.dataBlock.offset = sec.header.dataOffset
                        sec.dataBlock.size = sec.header.size
                    self.sectionTable.append(sec)
            
        self.finishParse()    
        return True