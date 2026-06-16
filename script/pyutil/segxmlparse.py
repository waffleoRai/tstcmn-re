#!/usr/bin/env python3

import xml.etree.ElementTree as ETree

def str2bool(val):
    #https://stackoverflow.com/questions/715417/converting-from-a-string-to-boolean-in-python
    val = val.lower()
    if val in ('y', 'yes', 't', 'true', 'on', '1'):
        return 1
    elif val in ('n', 'no', 'f', 'false', 'off', '0'):
        return 0
    else:
        raise ValueError("invalid truth value %r" % (val,))

class ProgSegment:
    def __init__(self):
        self.name = None
        self.symPrefix = None
        self.isBuildArtifact = False
        self.startAddrs = {}
        self.parentGroup = None
        
    def __str__(self):
        mystr = self.name
        if self.parentGroup is not None:
            mystr = self.parentGroup.__str__() + "/" + mystr
        return mystr
    
    def __repr__(self):
        return self.__str__()
    
    def __lt__(self, other):
        #Compare addresses from shared sections.
        #If no shared sections, just return false?
        commonSec = None
        for tkey in self.startAddrs:
            for okey in other.startAddrs:
                if tkey == okey:
                    commonSec = tkey
                    break
            if commonSec is not None:
                break
        if commonSec is not None:
            taddr = self.startAddrs[commonSec]
            oaddr = other.startAddrs[commonSec]
            return taddr < oaddr
        else:
            return False
           
    def fromXmlNode(self, element):
        if 'Name' in element.attrib:
            self.name = element.attrib['Name']
        if 'SymPrefix' in element.attrib:
            self.symPrefix = element.attrib['SymPrefix']
        if 'IsBuildChainArtifact' in element.attrib:
            self.isBuildArtifact = str2bool(element.attrib['IsBuildChainArtifact'])          
        
        for child in element:
            if child.tag == 'SegmentAddress':
                segname = None
                segaddr = 0
                if 'Section' in child.attrib:
                    segname = child.attrib['Section'] 
                if 'StartAddress' in child.attrib:
                    segaddr = int(child.attrib['StartAddress'], 16)
                if segname is not None:
                    self.startAddrs[segname] = segaddr
            else:
                print("Tag \"", child.tag, "\" not recognized for Segment")
                
class ProgSegmentGroup(ProgSegment):
    def __init__(self):
        super().__init__()
        self.children = []

    def fromXmlNode(self, element):
        if 'Name' in element.attrib:
            self.name = element.attrib['Name']
        if 'SymPrefix' in element.attrib:
            self.symPrefix = element.attrib['SymPrefix']
        if 'IsBuildChainArtifact' in element.attrib:
            self.isBuildArtifact = str2bool(element.attrib['IsBuildChainArtifact'])          
        
        for child in element:
            if child.tag == 'SegmentAddress':
                segname = None
                segaddr = 0
                if 'Section' in child.attrib:
                    segname = child.attrib['Section'] 
                if 'StartAddress' in child.attrib:
                    segaddr = int(child.attrib['StartAddress'], 16)
                if segname is not None:
                    self.startAddrs[segname] = segaddr
            elif child.tag == 'SegmentGroup':
                cnode = ProgSegmentGroup()
                cnode.fromXmlNode(child)
                cnode.parentGroup = self
                self.children.append(cnode)
            elif child.tag == 'Segment':
                cnode = ProgSegment()
                cnode.fromXmlNode(child)
                cnode.parentGroup = self
                self.children.append(cnode)                
            else:
                print("Tag \"", child.tag, "\" not recognized for SegmentGroup")
                
        if self.children:
            self.children.sort()
            
class ProgSection:
    def __init__(self):
        self.name = None
        self.startAddress = 0
        self.size = 0
        
    def __str__(self):
        return self.name
    
    def __repr__(self):
        return self.__str__()
    
    def __lt__(self, other):
        return self.startAddress < other.startAddress
           
    def fromXmlNode(self, element):
        if 'Name' in element.attrib:
            self.name = element.attrib['Name']
        if 'StartAddress' in element.attrib:
            self.startAddress = int(element.attrib['StartAddress'], 16)
        if 'Size' in element.attrib:
            self.size = int(element.attrib['Size'], 16)
            
class ProgramSegmentInfo:
    def __init__(self):
        self.ptrSize = 32
        self.arch = "x86"
        self.sections = []
        self.segments = []
           
    def fromXmlNode(self, element):
        if 'Arch' in element.attrib:
            self.arch = element.attrib['Arch']
        if 'PointerSize' in element.attrib:
            self.ptrSize = int(element.attrib['PointerSize'], 16)
        
        for child in element:
            if child.tag == 'Section':
                cnode = ProgSection()
                cnode.fromXmlNode(child)
                self.sections.append(cnode)
            elif child.tag == 'SegmentGroup':
                cnode = ProgSegmentGroup()
                cnode.fromXmlNode(child)
                self.segments.append(cnode)
            elif child.tag == 'Segment':
                cnode = ProgSegment()
                cnode.fromXmlNode(child)
                self.segments.append(cnode)                
            else:
                print("Tag \"", child.tag, "\" not recognized for ProgramUnit")
                
        if self.sections:
            self.sections.sort()
            
        if self.segments:
            self.segments.sort()         