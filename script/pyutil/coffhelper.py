#!/usr/bin/env python3

from . import coffstruct as COFFStruct
from . import cmnutil as CommonUtil
from . import coffconstant as COFFConst


class COFFObject:
    def __init__(self):
        self.filepath = None
        
        #Raw structures
        self.ispe = False
        self.dosInfo = COFFStruct.COFFDOSArea() 
        self.coffHeader = COFFStruct.COFFHeader()
        self.sections = {} #COFFSection
        
        #Extracted
        self.exportTable = None #COFFStruct.COFFExportTable()
        self.importTable = None #COFFStruct.COFFImportTable()
        self.baseRelocTable = [] #COFFBaseRelocBlock
        self.resourceTree = None #COFFResourceNode
        
    def rva2offset(self, rva):
        #Determine section
        for sname in self.sections:
            sec = self.sections[sname]
            if sec.rvaInSection(rva):
                return (rva - sec.header.vaddr) + sec.header.dataOffset
        return 0
    
    def getSectionContaining(self, rva):
        for sname in self.sections:
            sec = self.sections[sname]
            if sec.rvaInSection(rva):
                return sec
        return None        
    
    def getTableDataNode(self, secName, dataDirIndex):
        if self.coffHeader.opDataDir:
            checklen = len(self.coffHeader.opDataDir)
            if (checklen > dataDirIndex):
                dinfo = self.coffHeader.opDataDir[dataDirIndex]
                dnode = CommonUtil.SimpleFileRef()
                dnode.filePath = self.filepath
                dnode.address = dinfo.address
                dnode.offset = self.rva2offset(dinfo.address)
                dnode.size = dinfo.size
                return dnode
        if secName in self.sections:
            sec = self.sections[secName]
            return sec.dataBlock        
        return None     
        
    def getExportTableDataNode(self):
        #Check for an edata section or data dir
        return self.getTableDataNode(".edata", COFFConst.DATADIR_ENTRY_EXPORT_TABLE)
    
    def getImportTableDataNode(self):
        return self.getTableDataNode(".idata", COFFConst.DATADIR_ENTRY_IMPORT_TABLE)
    
    def getResourceTableDataNode(self):
        return self.getTableDataNode(".rsrc", COFFConst.DATADIR_ENTRY_RESOURCE_TABLE)
    
    def getBaseRelocTableDataNode(self):
        return self.getTableDataNode(".reloc", COFFConst.DATADIR_ENTRY_BASERELOC_TABLE)    
           
    def finishParse(self, be = False):
        #Read symbol table, if applicable
        #TODO
        
        #Read exports
        dnode = self.getExportTableDataNode()
        if dnode is not None:
            bindat = dnode.loadData()
            if bindat is not None:
                self.exportTable = COFFStruct.COFFExportTable()
                self.exportTable.readBin(bindat, dnode.address, be, 0)
        
        #Read imports
        #I've had issues with it ONLY loading the top level, so just load whole section...
        dnode = self.getImportTableDataNode()
        if dnode is not None:
            isec = self.getSectionContaining(dnode.address)
            bindat = isec.dataBlock.loadData()
            reloff = dnode.address - isec.dataBlock.address
            if bindat is not None:
                self.importTable = COFFStruct.COFFImportTable()
                self.importTable.readBin(bindat, dnode.address, be, reloff)        
        
        #Read resource
        dnode = self.getResourceTableDataNode()
        if dnode is not None:
            bindat = dnode.loadData()
            if bindat is not None:
                self.resourceTree = COFFStruct.COFFResourceNode()
                self.resourceTree.readDirBin(None, bindat, be, 0)
                #Update resource node file source locations!!
                rootAddr = dnode.address
                rootFileOff = dnode.offset
                leafList = self.resourceTree.getAllLeaves()
                for leafNode in leafList:
                    if leafNode.dataNode is not None:
                        leafNode.dataNode.filePath = self.filepath
                        leafAddr = leafNode.dataNode.address
                        leafPosDiff = leafAddr - rootAddr
                        leafNode.dataNode.offset = rootFileOff + leafPosDiff
                        
        #Read reloc
        dnode = self.getBaseRelocTableDataNode()
        if dnode is not None:
            bindat = dnode.loadData()
            if bindat is not None:
                pos = 0
                datlen = len(bindat)
                while (pos < datlen):
                    rblock = COFFStruct.COFFBaseRelocBlock()
                    pos += rblock.readBin(bindat, be, pos)
                    self.baseRelocTable.append(rblock)
                    
        #Read TLS table?
        
    def readCOFFFile(self, filepath, be = False):
        self.filepath = filepath
        with open(filepath, "rb") as inHandle:
            mpeek = inHandle.read(2)
            if mpeek == b'\x4d\x5a':
                self.ispe = True
            inHandle.seek(0)
            
            if self.ispe:
                #Read the DOS area
                rawb = inHandle.read(COFFConst.STRUCT_SIZE_DOS_HEADER)
                self.dosInfo.header.readBin(rawb, be)
                modernOff = self.dosInfo.header.e_lfanew
                dosAreaSize = modernOff - COFFConst.STRUCT_SIZE_DOS_HEADER
                self.dosInfo.program = CommonUtil.SimpleFileRef()
                self.dosInfo.program.filePath = filepath
                self.dosInfo.program.offset = COFFConst.STRUCT_SIZE_DOS_HEADER
                self.dosInfo.program.size = dosAreaSize
                inHandle.seek(modernOff + 4)
                
            #Read the COFF header (and "optional" header)
            rawb = inHandle.read(COFFConst.STRUCT_SIZE_COFF_MAIN_HEADER)
            self.coffHeader.mainHeader.readBin(rawb, be)
            ohsize = self.coffHeader.mainHeader.opHeaderSize
            peplus = False
            if ohsize > 0:
                rawb = inHandle.read(ohsize)
                pos = self.coffHeader.opCommon.readBin(rawb, be)
                peplus = self.coffHeader.opCommon.isPEPlus()
                if (pos < ohsize):
                    pos += self.coffHeader.opWin.readBin(rawb, be, peplus, pos)
                while (pos < ohsize):
                    #Read data dir entries
                    dde = CommonUtil.DataBlockRef()
                    pos += dde.readBin(rawb, be, pos)
                    self.coffHeader.opDataDir.append(dde)
                    
            #Read the section table
            secCount = self.coffHeader.mainHeader.secCount
            tsize = COFFConst.STRUCT_SIZE_SEC_HEADER * secCount
            rawb = inHandle.read(tsize)
            pos = 0
            for i in range(secCount):
                sec = COFFStruct.COFFSection()
                pos += sec.header.readBin(rawb, be, pos)
                sec.dataBlock = CommonUtil.SimpleFileRef()
                sec.dataBlock.address = sec.header.vaddr
                sec.dataBlock.filePath = filepath
                sec.dataBlock.offset = sec.header.dataOffset
                sec.dataBlock.size = sec.header.psize
                self.sections[sec.header.name] = sec
                
        self.finishParse(be)