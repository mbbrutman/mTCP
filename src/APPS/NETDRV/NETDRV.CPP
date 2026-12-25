/*

   mTCP NetDrive (NETDRV.CPP)
   Copyright (C) 2023-2026 Michael B. Brutman (mbbrutman@gmail.com)
   mTCP web page: http://www.brutman.com/mTCP/mTCP.html


   This file is part of mTCP.

   mTCP is free software: you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation, either version 3 of the License, or
   (at your option) any later version.

   mTCP is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with mTCP.  If not, see <http://www.gnu.org/licenses/>.


   Description: Command line utility for interacting with the NetDrive server.

*/


#include <dos.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>

#include <malloc.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "types.h"

#include "trace.h"
#include "timer.h"
#include "packet.h"
#include "utils.h"
#include "Arp.h"
#include "Ip.h"
#include "Dns.h"


#include "BPB.H"
#include "REQHDR.H"
#include "SHARED.H"
#include "ASMINC.H"



#define SERVER_NAME_MAXLEN           (80)
#define DRIVE_NAME_MAXLEN            (80)
#define OS_STRING_MAXLEN             (40)
#define MAX_PAYLOAD_LEN            (1024)
#define TAG_MAXLEN                   (65)      // Includes room for the nul char at the end.



// #define NETCD_DEBUG



#define SERVER_PROTOCOL_VERSION (3)

// Command line parameters
char     TargetServerAddrName[SERVER_NAME_MAXLEN];   // Target server name
IpAddr_t TargetServerAddr;                           // Target server Ip address
uint16_t TargetServerPort = 0;                       // Target server port
char     TargetDriveName[DRIVE_NAME_MAXLEN];         // Drive to connect to, includes NUL at end

int      readAheadParm = -1;                         // Readahead, in KB
int      maxWriteParm = -1;                          // Max write size in KB

// If you are doing goto_cp and a Tag is specified, then TagNum is 0.
// If TagNum is non-zero then use that.
char     Tag[TAG_MAXLEN];
int      TagNum = 0;
bool     TagDelMarker = false;

uint8_t  TargetDriveLetter = 0;                      // A=1, B=2, C=3, ... (0 is invalid)
bool     ReadOnly = false;

uint16_t TimeoutTicks = 18;
uint16_t TimeoutRetries = 3;

uint16_t UserSendDelay = 0xffff;


// 0 = not set, 1 = connect, 2 = disconnect, 3 = status, 4 = mark cp, 5 = goto cp, 6 = list cp
int Operation = 0;

// Local UDP port we will use for talking to the server.  Selected at random.
uint16_t OurPort = 0;


uint8_t SecondaryPDMsg = 0;

int Verbose = 0;


int DetectedCPU;
const char *CpuStrings[] = {"8088", "80286", "80386", "80486+"};

const char DOS_11_BPB_formatStr[] = "Detected DOS 1.x %uKB floppy image without a BPB.\n";


// Memory model notes
//
// If you use a memory model with far pointers your life is great, as you can
// use the mTCP library routines to copy Ethernet and IP addresses.  But if you
// use a small memory model (16 bit pointers) the compiler gets upset because
// all of the mTCP library routines will be using small pointers and you'll have
// some far pointers to work with.
//
// Same thing with the standard library routines like strcpy; they don't handle
// mixed pointer types in the same call.
//
// We want to use small memory models to cut down on the executable size, so define
// some helper macros to copy things one byte at a time.  It's not worth optimizing
// these.
//
// Use these because the standard mTCP ones won't work with mixed pointer types.
//
#define copyEth( target, source ) { for (int i=0; i<6; i++) { target[i] = source[i]; } }
#define copyIp( target, source ) { for (int i=0; i<4; i++) { target[i] = source[i]; } }
#define copyBytes( target, source, len ) { for (int i=0; i<len; i++) { target[i] = source[i]; } }

// Always leaves room for the terminating NULL.
#define copyStr( target, source, max ) { \
  int _i=0;                               \
  while (source[_i]) {                    \
    if ( _i == ((max)-1) ) break;         \
    target[_i] = source[_i];               \
    _i++;                                 \
  }                                      \
  target[_i]=0;                           \
}





Net_data_t far *net_data;
Unit_t far *curr_unit;

bool BlockDevice = false, CdromDevice = false;



// Command packet structure
//
// This is the command header between us and the server.  A data payload is
// optional and will appear after this structure on the wire.

#pragma enum minimum ;
typedef enum {
  Op_Connect    = 1,
  Op_Disconnect = 2,
  Op_Read       = 3,
  Op_Write      = 4,
  Op_Write_V    = 5,
  Op_Mark_Chkp  = 6,
  Op_Goto_Chkp  = 7,
  Op_List_Chkp  = 8
} Operation_t;

typedef struct {
  uint16_t    Version;
  uint16_t    Session;
  uint16_t    Sequence;
  Operation_t Operation;
  uint8_t     Result;
  uint32_t    StartSec;
  uint16_t    SecCount;
  uint16_t    CmdExt;
} Command_Packet_t;


// Outgoing Command packet structure.  Includes space for the Ethernet,
// IP and UDP headers so that we don't have to let the UDP library malloc
// them and do a memcpy.

typedef struct {
  UdpPacket_t      udpHdr;     // Space for Ethernet, IP and UDP headers.
  Command_Packet_t cmdPkt;     // Command structure
  uint8_t          payload[256];
} Outgoing_Command_Packet_t;


typedef struct {
  uint8_t          macAddr[6];
  uint16_t         clientType;
  uint16_t         blockSize;
  char             osString[OS_STRING_MAXLEN];       // Note, this includes a terminating NUL char
  char             remoteImage[DRIVE_NAME_MAXLEN];   // And this does too ... because why not.
} ConnectPayload_t;

// Global variables: One incoming and one outgoing Command packet.
Outgoing_Command_Packet_t OutgoingCmdPkt;
Command_Packet_t ReceivedCmdPkt;

// The biggest incoming packet for this program should be an error
// message, which will never be this large.
uint8_t  ReceivedCmdPkt_OptPayload[MAX_PAYLOAD_LEN+1];
uint16_t ReceivedCmdPkt_OptPayloadLen;

bool RespReceived;


// Randomly generated sequence number used when we first establish
// a connection.  Subsequent commands should use increasing sequence
// numbers so that we can detect old duplicate UDP packets.
uint16_t Sequence = 0;

uint16_t Session = 0;


#pragma pack (1)

typedef struct {
  uint32_t filesize32;
  uint16_t flags;           // Right now 0x00 for read-write, 0x01 for read only.
  union {
    struct {
      uint8_t  jump[3];         // Boot sector start.
      uint8_t  oemName[8];      // OEM name.
      union {
        uint8_t  bpbBytes[25];  // 25 bytes of the BPB that we care about.
        BPB_t    bpb;
      } bpb_u;
      uint8_t  reserved[28];    // Only want the first 64 bytes of the boot sector.
      uint8_t  mediaDesc;       // From the first byte of the FAT.
    } c1;
    struct {
      uint32_t blocks;
      uint8_t  leadout[4];
      unsigned long long int filesize64;
    } c2;
  } client_u;
} Connect_Resp_t;



// BPB structures for DOS 1.x 160 and 320K diskettes.

static const BPB_t DOS_1_160KB = {512, 1, 1, 2,  64, 320, 0xfe, 1, 8, 1, 0, 0};
static const BPB_t DOS_1_320KB = {512, 2, 1, 2, 112, 640, 0xff, 1, 8, 2, 0, 0};




// Ctrl-Break and Ctrl-C handler.  Check the flag once in a while to see if
// the user wants out.

volatile uint8_t CtrlBreakDetected = 0;

void __interrupt __far ctrlBreakHandler( ) {
  CtrlBreakDetected = 1;
}


void localEndStack( );
void connectNetDriveToPD( void );

void doConnect( void );
void doDisconnect( void );
void doStatus( void );
void doMarkChkp( void );
void doGotoChkp( void );
void doListChkp( void );
void doSetReadAhead( void );
void doSetMaxWriteSize( void );
void doSetSendDelay( bool silent );
void parseArgs( int argc, char *argv[] );



// ==========================================================================
//
// Signature to verify we have found the NetData structure in memory.
// The last two bytes are the major and minor revision numbers.
static const char Signature[] = {'N', 'E', 'T', 'D', 'R', 'I', 'V', 'E', 0x00, SHARED_DATA_VERSION};

bool checkSignature( uint8_t far *target ) {
  bool match = true;
  for ( int i=0; i < sizeof(Signature); i++ ) {
    if ( target[i] != Signature[i] ) {
      match = false;
      break;
    }
  }
  return match;
}



// ==========================================================================
//
// Functions for finding NetDrive in memory.

extern void getListOfLists( void far *target);
#pragma aux getListOfLists = \
  "mov   ah, 0x52"           \
  "int   0x21"               \
  "mov   [si], bx"           \
  "mov   [si+2], es"         \
  parm   [si];

Net_data_t far * findNetDriveFromDPBList( void ) {

  #ifdef NETCD_DEBUG
  if ( Verbose ) puts( "findNetDriveFromDPBList" );
  #endif

  // This is gross ..  DOS 4 changed some of the offsets.
  int offset = 0;
  if ((dosVersion( ) & 0xFF) > 3) offset++;

  uint8_t far *lol;  // Yes, Lists Of Lists. ;-0

  getListOfLists( &lol );

  // The first element is a pointer to the DPB chain.
  uint8_t far *dpb = *(uint8_t far * far *)lol;

  while ( FP_OFF(dpb) != 0xffff ) {
    uint8_t far *deviceHeader = *(uint8_t far * far *)(dpb+0x12+offset);

    #ifdef NETCD_DEBUG
    if ( Verbose ) {
      printf( "  DPB: %04X:%04X, drive letter: %c, device header: %04X:%04X\n",
              FP_SEG(dpb), FP_OFF(dpb), dpb[0] + 'A', FP_SEG(deviceHeader), FP_OFF(deviceHeader) );
    }
    #endif

    bool match;
    uint8_t far *v = deviceHeader;
    for ( int i=0; i < 128; i++, v++ ) {
      if ( checkSignature( v ) ) {

        Net_data_t far *rc = (Net_data_t far *)(v + sizeof(Signature));

        // If we didn't get the first drive letter at driver init time, set it
        // now to be consistent.  (This only happens under DOS 2.x.)
        if ( rc->firstDriveLetter == 0 ) { rc->firstDriveLetter = dpb[0] + 'A'; }

        #ifdef NETCD_DEBUG
        if ( Verbose ) {
          printf( "  Signature found, DPB: %04X:%04X, drive letter: %c, device header: %04X:%04X\n",
                  FP_SEG(dpb), FP_OFF(dpb), dpb[0] + 'A', FP_SEG(deviceHeader), FP_OFF(deviceHeader) );
        }
        #endif

        return rc; 
      }
    }

    dpb = *(uint8_t far * far *)(dpb+0x18+offset);
  }

  return NULL;
}


Net_data_t far *findNetDriveFromFilename( void ) {

  #ifdef NETCD_DEBUG
  if ( Verbose ) puts( "findNetDriveFromFilename" );
  #endif

  Net_data_t far *rc = NULL;

  uint16_t driverFileHandle = openFileWithHandle( "NETCD000" );
  if ( driverFileHandle == 0 ) {
    #ifdef NETCD_DEBUG
    if ( Verbose ) { printf( "  NETCD000 device driver not found.\n" ); }
    #endif
    return rc;
  }

  #ifdef NETCD_DEBUG
  if ( Verbose ) { printf( "  Driver handle for NETCD000: %02X\n", driverFileHandle ); }
  #endif

  // Use a standard DOS IOCTL read call to get the device driver header.
  // Once we have the header we will also grab the STRATEGY and INTERRUPT
  // offsets so that we can make direct calls to the driver later if needed.

  typedef struct {
    uint8_t      command;
    uint8_t far *headerAddr;
  } GetDriverHeader_t;

  GetDriverHeader_t getDriverHeader;
  getDriverHeader.command = 0;         // Tell the driver to give us the address of it's header.
  getDriverHeader.headerAddr = 0;

  GetDriverHeader_t far**p = (GetDriverHeader_t far **)MK_FP(FP_SEG(&getDriverHeader), FP_OFF(&getDriverHeader));

  int ioctl_rc = ioctl_read_char( driverFileHandle, sizeof(getDriverHeader), p );

  closeFileWithHandle( driverFileHandle );

  #ifdef NETCD_DEBUG
  if ( Verbose ) { printf( "  IOCTL read return code: %u\n", ioctl_rc ); }
  #endif

  if ( ioctl_rc ) {
    printf( "Error: IOCTL read from NETCD000 failed: %02X\n", ioctl_rc );
    return rc;
  }

  // No need to check the name in the driver header.  If the open worked the
  // device driver name is correct.
  if ( (getDriverHeader.headerAddr == 0) ) {
    puts( "Bad driver header address received from IOCTL call to NETCD000");
    return rc;
  }

  // Find the signature.

  bool match;
  uint8_t far *v = getDriverHeader.headerAddr;
  for ( int i=0; i < 128; i++, v++ ) {
    if ( checkSignature( v ) ) {
      rc = (Net_data_t far *)(v + sizeof(Signature));
      break;
    }
  }

  if ( rc == NULL ) {
    puts( "Driver opened but no signature match." );
  }

  return rc;
}




char CDROM_First_Letter;
bool MSCDEX_found;

typedef struct {
  uint8_t subUnit;
  uint16_t deviceHeaderOffset;
  uint16_t deviceHeaderSegment;
} DeviceList_t;



char getFirstCDRomDriveLetter( Net_data_t far *sharedArea ) {

  #ifdef NETCD_DEBUG
  if ( Verbose ) puts( "getFirstCDRomDriveLetter" );
  #endif

  uint8_t firstCDRomLetter = 0;

  uint32_t far *int2F = (uint32_t far *)MK_FP( 0, (0x2F*4) );

  if (*int2F == 0) {
    #ifdef NETCD_DEBUG
    if ( Verbose ) puts( "  INT 2F not available" );
    #endif
    return 0;
  }

  int mscdexDrives = getMSCDEXDrives( );

  if ( mscdexDrives  == 0 ) {
    #ifdef NETCD_DEBUG
    if ( Verbose ) puts( "  MSCDEX not found" );
    #endif
    return 0;
  }

  MSCDEX_found = true;

  DeviceList_t devices[26];
  char letters[26];

  getCDRomDeviceList( devices );
  getCDRomDeviceLetters( letters );

  #ifdef NETCD_DEBUG
  if ( Verbose ) puts("  MSCDEX drive table: (Letter, Device Header Address, SubUnit)");
  #endif
  for (int i=0; i < mscdexDrives; i++ ) {
    #ifdef NETCD_DEBUG
    if ( Verbose ) printf( "    %c, %04X:%04X, %hu\n", letters[i]+'A', devices[i].deviceHeaderSegment, devices[i].deviceHeaderOffset, devices[i].subUnit);
    #endif
    if ( (devices[i].deviceHeaderSegment == FP_SEG(sharedArea)) && (devices[i].subUnit == 0) ) {
      firstCDRomLetter = letters[i]+'A';
    }
  }

  #ifdef NETCD_DEBUG
  if ( Verbose ) printf( "  NETCD000: First assigned drive letter (from MSCDEX): %c\n", firstCDRomLetter );
  #endif

  return firstCDRomLetter;
}



// NetCD strategy and interrupt fields; we might need these later so if
// we find CDROM support is enabled stash these away.

void far *NetDrive_cdrom_strategy;
void far *NetDrive_cdrom_interrupt;

extern void callStrategy(void far *);
#pragma aux callStrategy = \
  "push ds"              \
  "push es"              \
  "push ss"              \
  "pop  ds"              \
  "push ss"              \
  "pop  es"              \
  "call NetDrive_cdrom_strategy" \
  "pop  es"              \
  "pop  ds"              \
  parm [bx];

extern void callInterrupt(void);
#pragma aux callInterrupt = \
  "push ds"              \
  "push ss"              \
  "pop  ds"              \
  "call NetDrive_cdrom_interrupt" \
  "pop  ds";



Unit_t far * getCurrUnit_cdrom( uint8_t targetDrive ) {

  // If CDROM support is loaded we have already called to the driver once to get the
  // driver header.  Map the supplied targetDrive to a unit number and call the driver
  // again to get the unit data.

  uint8_t targetUnit = (TargetDriveLetter + 'A' - 1) - CDROM_First_Letter;
  
  typedef struct {
    uint8_t         command;
    Net_data_t far *net_data;
    Unit_t     far *unit;
  } ioctl_data_t;

  ioctl_data_t ioctl_data;
  ioctl_data.command = 129;

  ioctl_data_t far **p = (ioctl_data_t far **)MK_FP(FP_SEG(&ioctl_data), FP_OFF(&ioctl_data));

  ReqHdr_IOCTL_Read_MSCDEX_t getUnitAddr_rh;

  getUnitAddr_rh.rh.len = 18;
  getUnitAddr_rh.rh.unitCode = targetUnit;
  getUnitAddr_rh.rh.command = 3;
  getUnitAddr_rh.rh.status = 0;
  getUnitAddr_rh.mediaDesc = 0;
  getUnitAddr_rh.buf = (uint8_t far *)p;


  #ifdef NETCD_DEBUG
  printf( "getCDRomUnit: Current stack segment: %02X\n", FP_SEG(&ioctl_data) );
  printf( "getCDRomUnit: User buffer address: %04X:%04X\n", FP_SEG(&(getUnitAddr_rh.buf)), FP_OFF(&(getUnitAddr_rh.buf)) );
  #endif

  callStrategy( &getUnitAddr_rh );
  callInterrupt( );

  if ( getUnitAddr_rh.rh.status != 0x0100 ) {
    printf( "NETCD000: Failed to get unit data area.\n" );
    return NULL;
  }

  return ioctl_data.unit;
}


Unit_t far * getCurrUnit_block( uint8_t targetDrive ) {

  // We use IOCTL to get a pointer to the net_data structure and the unit the
  // user wants to manipulate.

  typedef struct {
    Net_data_t far *net_data;
    Unit_t     far *unit;
  } ioctl_data_t;

  ioctl_data_t ioctl_data;

  // We need a far pointer to a far pointer that points at a Net_data_t structure.

  ioctl_data_t far **p = (ioctl_data_t far **)MK_FP(FP_SEG(&ioctl_data), FP_OFF(&ioctl_data));

  int rc = ioctl_read( TargetDriveLetter, sizeof(ioctl_data), p );
  if ( rc != sizeof(ioctl_data) ) {
    puts( "Error: Not a NetDrive device or wrong version." );
    exit(1);
  }

  uint8_t far *v = ((uint8_t far *)net_data) - sizeof(Signature);
  if ( checkSignature( v ) == false ) {
    puts( "Error: Version mismatch between this program and the NetDrive device driver." );
    exit(1);
  }

  return ioctl_data.unit;
}




static char *CopyrightMsg = "mTCP NetDrive by M Brutman (mbbrutman@gmail.com) (C)opyright 2008-2026\nVersion: " __DATE__ "\n\n";

int main( int argc, char *argv[] ) {

  printf( CopyrightMsg );

  parseArgs( argc, argv );

  DetectedCPU = getCPUType( );


  // Find our shared data area so we can get the count of block and cdrom devices.

  net_data = findNetDriveFromDPBList( );
  if ( net_data == NULL ) {
    net_data = findNetDriveFromFilename( );
    if ( net_data == NULL ) {
      puts( "Error: NetDrive is not loaded." );
      exit( 1 );
    }
  }

  if (net_data->cdrom_units) {

    // If we have cdrom devices we need to do extra work to get the first drive letter.
    // This will fail if MSCDEX is not present or didn't use NETCD000.
    CDROM_First_Letter = getFirstCDRomDriveLetter( net_data );

    // These might be needed later when we want to get the unit number for a cdrom.
    // The segment comes straight from our pointer.  The offsets have to be read through the pointer.
    uint8_t far *driverHeader = (uint8_t far *)MK_FP( FP_SEG(net_data), 0 );
    NetDrive_cdrom_strategy = MK_FP( FP_SEG(driverHeader), ((uint16_t far *)driverHeader)[3] );
    NetDrive_cdrom_interrupt = MK_FP( FP_SEG(driverHeader), ((uint16_t far *)driverHeader)[4] );

    if (Verbose) {
      #ifdef NETCD_DEBUG
      printf( "NETCD000: STRATEGY: %04X:%04X, INTERRUPT: %04X:%04X\n",
              FP_SEG(NetDrive_cdrom_strategy), FP_OFF(NetDrive_cdrom_strategy),
              FP_SEG(NetDrive_cdrom_interrupt), FP_OFF(NetDrive_cdrom_interrupt) );
      #endif
    }

  }

  // If TargetDriveLetter was set tell us what it is and set curr_unit.

  if ( TargetDriveLetter ) {

    if (net_data->block_units) {
      if ( TargetDriveLetter + 'A' - 1 >= net_data->firstDriveLetter && TargetDriveLetter + 'A' - 1 < net_data->firstDriveLetter + net_data->block_units ) {
        if ( Verbose ) printf("Target drive %c: is a block device.\n", TargetDriveLetter + 'A' - 1);
        BlockDevice = true;
        curr_unit = getCurrUnit_block( TargetDriveLetter );
      }
    }
    if ( (BlockDevice == false) && (net_data->cdrom_units > 0) && (CDROM_First_Letter > 0) ) {
      if ( (TargetDriveLetter + 'A'- 1) >= CDROM_First_Letter && (TargetDriveLetter + 'A' - 1) < CDROM_First_Letter + net_data->cdrom_units ) {
        if ( Verbose ) printf("Target drive %c: is a cdrom device.\n", TargetDriveLetter + 'A' - 1);
        CdromDevice = true;
        curr_unit = getCurrUnit_cdrom( TargetDriveLetter );
      }
    } 
    if ( BlockDevice == false && CdromDevice == false ) {
      printf("Target drive %c: is not a NetDrive device.\n", TargetDriveLetter + 'A' - 1);
      if ( (net_data->cdrom_units > 0) && (MSCDEX_found == false) ) {
        puts("Did you forget to load MSCDEX? We couldn't find it.");
      }
      puts("");

    }

  }




  if ( Verbose ) {
    printf( "NetDrive device opened, IOCTL_read data: %04X:%04X %04X:%04X\n\n",
            FP_SEG(net_data), FP_OFF(net_data), FP_SEG(curr_unit), FP_OFF(curr_unit) );
  }


  // Sleazy - see if we need to set the timeout or retry values.

  char *tmpValStr = getenv( "NETDRIVE_TIMEOUT" );
  if ( tmpValStr != NULL ) {
    uint16_t tmpVal = atoi(tmpValStr);
    if ( (tmpVal > 0) && (tmpVal < 21) ) {
      TimeoutTicks = tmpVal * 18;
      net_data->timeoutThreshold = TimeoutTicks;
    }
  }

  tmpValStr = getenv( "NETDRIVE_RETRIES" );
  if ( tmpValStr != NULL ) {
    uint16_t tmpVal = atoi(tmpValStr);
    if ( (tmpVal > 0) && (tmpVal < 11) ) {
      TimeoutRetries = tmpVal;
      net_data->retries = TimeoutRetries;
    }
  }

  if ( Operation == 3 ) {
    doStatus( );
    return 0;
  }

  if ( curr_unit == NULL ) exit(1);


  // For most remaining operations we are going to be using the nework
  // so set it up now.
  if ( Utils::parseEnv( ) != 0 ) { exit(1); }

  if (MyMTU < 1200) {
    printf("Your MTU setting of %u is below the minimum requirement of 1200.\n"
           "Please update your MTU setting in the mTCP config file.\n", MyMTU);
    exit(1);
  }

  if ( Operation == 1 ) {
    doConnect( );
  } else {
    
    if ( curr_unit->session == 0 ) {
      puts( "That drive is not connected." );
    } else {

      switch (Operation) {
        case 2: { doDisconnect( ); break; }
        case 4: { doMarkChkp( ); break; }
        case 5: { doGotoChkp( ); break; }
        case 6: { doListChkp( ); break; }
        case 7: { doSetReadAhead( ); break; }
        case 8: { doSetMaxWriteSize( ); break; }
        case 9: { doSetSendDelay( false ); break; }
      }

    }

  }

  // No matter how these end, if we left the mTCP stack running terminate it
  // and reconnect the device driver to the packet driver if there are still
  // connected drives.

  localEndStack( );
  connectNetDriveToPD( );

  return 0;
}



static const char ExitMsg[] = "User exit detected: ending\n";

bool checkUserExit( void ) {

  if ( CtrlBreakDetected ) {
    puts( ExitMsg );
    return true;
  }

  if ( biosIsKeyReady( ) ) {
    char c = biosKeyRead( );
    if ( (c == 27) || (c == 3) ) {
      puts( ExitMsg );
      return true;
    }
  }

  return false;
}



// resolveServer
//
// Call after you have initialized mTCP so that we can do ARP and DNS
// resolution.  Returns 0 if good, -1 if not.

int resolveServer( void ) {

  printf( "Resolving %s, press [ESC] to abort.\n", TargetServerAddrName );

  // Resolve the name and definitely send the request
  int8_t rc = Dns::resolve( TargetServerAddrName, TargetServerAddr, 1 );

  if ( rc >= 0 ) {
    while ( 1 ) {
      if ( checkUserExit( ) ) { return -1; }
      if ( !Dns::isQueryPending( ) ) break;

      Utils::processPackets( );
      Dns::drivePendingQuery( );
    }
  }

  // Query is no longer pending.  Did we get an answer?
  if ( Dns::resolve( TargetServerAddrName, TargetServerAddr, 0 ) != 0 ) {
    printf( "Error: Could not resolve %s to an IP address.\n", TargetServerAddrName );
    return -1;
  }

  if ( Verbose ) {
    printf( "\nServer IP address is: %u.%u.%u.%u\n",
            TargetServerAddr[0], TargetServerAddr[1], TargetServerAddr[2], TargetServerAddr[3] );
  }

  return 0;
}


// Incoming UDP packet handler that is used for receiving responses from the server.
//
// Checks the incoming packet to see if the Session, Sequence and Operation matches
// the last outgoing packet.  If it does then the packet and optional payload are
// copied to global variables where they can be inspected later.
//
// If we sent the server a bad sequence number or we receive a bad sequence number
// then it will look like the request we sent never got a response because we only
// set RespReceived to true when the Sequence, Session and Operation match.

void udpHandler( const uint8_t *packet, const UdpHeader *udp ) {

  // Is this from the correct IP address and port?
  //
  // Remember that the IP header is always after the Ethernet header,
  // but the UDP header depends on if IP options were sent.

  IpHeader *ip = (IpHeader *)(packet + sizeof(EthHeader));

  if ( Ip::isSame( ip->ip_src, TargetServerAddr ) && (ntohs(udp->src) == TargetServerPort) ) {

    // Command starts right after the UDP header.
    Command_Packet_t *cmdResp = (Command_Packet_t *)(udp+1);

    if ( cmdResp->Version != SERVER_PROTOCOL_VERSION ) {

      if ( OutgoingCmdPkt.cmdPkt.Operation == Op_Connect ) {
        strcpy( (char *)ReceivedCmdPkt_OptPayload, "The server doesn't understand this version of the client." );
        ReceivedCmdPkt.Result = 1;
        RespReceived = true;
      } else {
        printf( "Error: Wrong server protocol version.  Expected %d, received %d\n",
            SERVER_PROTOCOL_VERSION, cmdResp->Version);
      }

    } else {

      // Validate the incoming operation and sequence number.

      if ( (cmdResp->Operation == OutgoingCmdPkt.cmdPkt.Operation) && (cmdResp->Sequence == Sequence) ) {

        // Now check the session number too.  (The Connect command is a special
        // case as there is no Session number to compare against.)
        if ( (cmdResp->Operation == Op_Connect) ||
             ((cmdResp->Operation > Op_Connect) && (cmdResp->Session == Session)) ) {

          memcpy( &ReceivedCmdPkt, cmdResp, sizeof(Command_Packet_t) );
          RespReceived = true;

          ReceivedCmdPkt_OptPayloadLen = ntohs(udp->len) - sizeof(Command_Packet_t) - sizeof(UdpHeader);

          if (ReceivedCmdPkt_OptPayloadLen > MAX_PAYLOAD_LEN) {
            ReceivedCmdPkt_OptPayloadLen = MAX_PAYLOAD_LEN;
          }
          memcpy( ReceivedCmdPkt_OptPayload, (uint8_t *)(cmdResp+1), ReceivedCmdPkt_OptPayloadLen );

          // Set the last byte after the optional payload to a nul char.  This
          // covers the case where the server sends us an information message
          // in the payload.  (We left space for this nul in the payload.)
          //
          // Normally we just get one reply back from the server when this program
          // is run so we don't have to do this because the buffer is initialized
          // to zeros.  But if we ever sent more than one message we
          // can't count on that.
          ReceivedCmdPkt_OptPayload[ReceivedCmdPkt_OptPayloadLen] = 0;
        }
        else {
          printf( "Error: Bad session.  Expected %d, received %d\n", Session, cmdResp->Session );
        }
      }
      else {
        printf( "Error: Unexpected response: Session: %u, Seq: %u, Op: %u\n",
                cmdResp->Session, cmdResp->Sequence, cmdResp->Operation );
      }

    }

  }

  Buffer_free( packet );

}


// sendMsgAndWait
//
// Return codes:
//
// 0 - Good, message sent and a response received. (It might be a bad
//     return code, but you got a response.
// 1 - Error trying to send.
// 2 - Timeout waiting for a response.

// Fixme: Add return codes for good, hard error and timeout
//
// For now, 0 is good and anything else is bad.

int sendMsgAndWait( Operation_t op, int16_t payloadLen, char *msgName, int opTimeout ) {

  // Setup the easy parts of the packet header.

  // Zero out the UDP header and the fixed portion of the packet.
  // If there is a payload then it was already setup before calling here
  // so don't touch it.
  memset( &OutgoingCmdPkt, 0, sizeof(UdpPacket_t) + sizeof(Command_Packet_t) );

  OutgoingCmdPkt.cmdPkt.Operation = op;
  OutgoingCmdPkt.cmdPkt.Version = SERVER_PROTOCOL_VERSION;
  OutgoingCmdPkt.cmdPkt.Session = Session;
  OutgoingCmdPkt.cmdPkt.Sequence = Sequence;

  int outgoingLen = sizeof(Command_Packet_t) + payloadLen;

  RespReceived = false;
  ReceivedCmdPkt_OptPayloadLen = 0;


  // Send the UDP packet.  This should always work, as we have already
  // gone through ARP resolution and we are not using features that would
  // cause a hard failure from sendUdp.


  clockTicks_t startTime = TIMER_GET_CURRENT( );

  while ( true ) {

    int rc = Udp::sendUdp( TargetServerAddr, OurPort, TargetServerPort, outgoingLen, (uint8_t *)&OutgoingCmdPkt, 1 );

    if ( rc == 0 ) {
      break;
    } else if ( rc == -1 ) {
      printf( "Error: Failed to send %s message.\n", msgName );
      return 1;
    }

    if ( Timer_diff( startTime, TIMER_GET_CURRENT( ) ) > TIMER_MS_TO_TICKS( 2000 ) ) {
      printf( "Error: ARP timeout while sending %s message.\n", msgName );
      return 1;
    }

    Utils::processPackets( );
  }


  // Now wait for the UDP response

  while ( RespReceived == false ) {
    if ( Timer_diff( startTime, TIMER_GET_CURRENT( ) ) > TIMER_SECS_TO_TICKS( opTimeout) ) {
      printf( "Error: Timeout waiting for %s message response.\n", msgName );
      return 2;
    }
    Utils::processPackets( );
  }

  return 0;
}



void doStatus( void ) {

  Unit_t far *unitStart = (Unit_t far *)(MK_FP(FP_SEG(net_data), net_data->unit_start_offset ));

  printf( "Config: Block units: " );

  if ( net_data->block_units == 0 ) {
    printf( "(None)" );
  } else {
    printf( "(%u) %c: to %c:", net_data->block_units, net_data->firstDriveLetter, net_data->firstDriveLetter + net_data->block_units - 1 );
  }

  printf( ", CDROM units: " );
  if ( net_data->cdrom_units == 0 ) {
    puts( "(None)\n" );
  } else {
    if ( CDROM_First_Letter == 0 ) {
      printf( "(%u) Not assigned; run MSCDEX\n\n", net_data->cdrom_units );
    } else {
      printf( "(%u) %c: to %c:\n\n", net_data->cdrom_units, CDROM_First_Letter, CDROM_First_Letter + net_data->cdrom_units - 1 );
    }
  }

  if (net_data->connectedCount == 0) {
    puts( "No connected drives." );
    return;
  }

  printf( "Our IP addr: %u.%u.%u.%u, UDP Port:%u, MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
          net_data->my_ip[0], net_data->my_ip[1], net_data->my_ip[2], net_data->my_ip[3], net_data->my_port,
          net_data->my_mac[0], net_data->my_mac[1], net_data->my_mac[2],
          net_data->my_mac[3], net_data->my_mac[4], net_data->my_mac[5] );

  printf( "Packet driver int: 0x%X, Netdrive pass-through int: ", net_data->pkt_drv_int );

  if ( net_data->pkt_drv_int2 ) {
    printf("0x%X\n", net_data->pkt_drv_int2 );
  } else {
    puts( "NA" );
  }

  printf( "Received packets: All: %lu, To our MAC addr: %lu, To our IP/UDP: %lu\n",
          net_data->count_r_total, net_data->count_r_our_mac, net_data->count_r_our_udp );
  printf( "Arp replies sent: %lu, Packet send errors: %lu\n\n",
          net_data->count_arp_resp, net_data->count_pkt_send_errors );

  puts( "#: Server address, Session number, Remote Image, Blks In, Blks Out, Retries\n" );
  for (int i=0; i < net_data->cdrom_units + net_data->block_units; i++ ) {

    // The driver only holds 40 chars, so that's all we're going to get here
    // even though we might have sent up to 80 chars to the server.
    char tmpDriveName[DRIVE_NAME_MAXLEN];
    copyStr( tmpDriveName, unitStart[i].remoteName, DRIVE_NAME_MAXLEN);

    char letter;

    if ( i < net_data->block_units ) {
      letter = net_data->firstDriveLetter + i;
    } else {
      letter = (i - net_data->block_units) + CDROM_First_Letter;
    }

    if (unitStart[i].session != 0) {

      printf( "%c: %u.%u.%u.%u:%u, %5u, %s %s, %lu, %lu, %lu\n", letter,
            unitStart[i].server_ip[0], unitStart[i].server_ip[1],
            unitStart[i].server_ip[2], unitStart[i].server_ip[3],
            unitStart[i].server_port, unitStart[i].session, tmpDriveName,
            unitStart[i].readonly?"(RO)":"(RW)",
            unitStart[i].blocks_read, unitStart[i].blocks_written, unitStart[i].retries);
    }

  }

}



// Just a wrapper around the mTCP library initStack call that spits out an
// error message for us.

static bool endStackRequired = false;

int localInitStack( void ) {
  // No sockets, no buffers TCP buffers
  int rc = Utils::initStack( 0, 0, ctrlBreakHandler, ctrlBreakHandler );
  if ( rc ) {
    puts( "Failed to initialize the network." );
  } else {
    endStackRequired = true;
  }
  return rc;
}

void localEndStack( void ) {
  if ( endStackRequired ) Utils::endStack( );
  endStackRequired = false;
}


// connnectNetDrive and disconnectNetDrive
//
// These two functions connect and disconnect NetDrive to the packet driver.
// The key part is managing the handle and receiver functions.
//
// In the simple case there is just one software interrupt for a packet
// driver specified in the config file.  If there is a second then we
// actively manage it, installing and removing our pass-through packet driver
// when we connect or disconnect.
//
// At the end of execution, if there are any connected netdrives we
// need to ensure we are connected again.  Likewise, if there are no
// connected hard drives then basically "unload" our pass-through packet driver
// so everything operates normally against the real packet driver.



// connectNetDriveToPD
//
// Connect the device driver to the packet driver if needed.  Also install
// the pass-through driver if needed.  This should always be safe to call.

void connectNetDriveToPD( void ) {

  // If there is nothing to connect or we are already connected, do nothing.
  if ( (net_data->connectedCount == 0) || (net_data->pkt_drv_int != 0) ) {
    return;
  }

  uint8_t primaryInt = Utils::getPacketInt();

  int rc = Packet_init2( primaryInt, net_data->segment, net_data->receiverFuncOffset );

  // This should never happen because we already know the packet driver is good.  
  if ( rc == -1 ) {
    puts( "Error: Failed to connect to the packet driver.  Please report this bug." );
    exit(1);
  }

  net_data->pkt_drv_handle = Packet_getHandle( );
  net_data->pkt_drv_int = primaryInt;

  // Modify the device driver code to call the packet driver where it lives.
  // Doing this is better than dealing with a large jump table of interrupt instructions.
  uint8_t far * intNumber = (uint8_t far *)MK_FP(net_data->segment, net_data->intInstOffset);
  *(intNumber+1) = primaryInt;


  // Hide the packet driver by altering its signature so that nothing else
  // tries to use it.  (NetDrive has asked for all packet types, so they
  // should not be able to use it.)
  uint8_t far * far * primaryIntCode = (uint8_t far * far *)MK_FP( 0x0, primaryInt * 4 );
  (*(primaryIntCode))[3] = '_';


  // Hook the secondary packet interrupt if it was specified.  If it fails
  // show a message, but it is not fatal.

  uint8_t secondaryInt = Utils::getPacketInt2();

  if ( secondaryInt ) {

    uint16_t far * intCode = (uint16_t far *)MK_FP( 0x0, secondaryInt * 4 );

    bool vacant = ((*intCode == 0x0000) && (*(intCode+1) == 0x0000)) ||
                  ((*intCode == 0xF815) && (*(intCode+1) == 0xF000));

    if ( !vacant ) {
      printf( "Error: Pass-through packet driver not installed because 0x%X is in use.", secondaryInt );
    } else {
      uint16_t far *intVector = (uint16_t far *)MK_FP( 0x0, secondaryInt * 4 );
      *intVector = net_data->shimOffset;
      *(intVector+1) = net_data->segment;
      net_data->pkt_drv_int2 = secondaryInt;
      SecondaryPDMsg = 1;
    }
  }

  // Enable the device driver to receive messages.
  net_data->pkt_recv_on = 1;
}


// disconnectNetDriveFromPD
//
// Disconnect the device driver from the primary packet driver.  This should
// always be safe to call.

void disconnectNetDriveFromPD( void ) {

  if ( net_data->pkt_drv_int == 0 ) return;

  // First tell the driver to stop processing incoming packets.
  net_data->pkt_recv_on = 0;

  // Disconnect from the packet driver using release_type.
  Packet_setHandle( net_data->pkt_drv_handle );
  Packet_setInt( net_data->pkt_drv_int );
  Packet_release_type( );

  // Wipe out pkt_drv_handle and pkt_drv_int to make it clear we are not connected.
  net_data->pkt_drv_handle = 0;
  net_data->pkt_drv_int = 0;

  // Restore the signature of the primary packet driver.
  uint8_t primaryInt = Utils::getPacketInt();
  uint8_t far * far * intCode = (uint8_t far * far *)MK_FP( 0x0, primaryInt * 4 );
  (*(intCode))[3] = 'P';

  // Unhook the secondary packet interrupt if it was specified.  We're just
  // going to use zeros, which works even on a PCjr.  Only unhook it if we
  // hooked it ourselves so we don't clobber something else.
  if ( Utils::getPacketInt2() ) {
    uint16_t far *intVector = (uint16_t far *)MK_FP( 0x0, Utils::getPacketInt2() * 4 );
    if ( (*intVector == net_data->shimOffset) && (*(intVector+1) == net_data->segment) ) {
      *intVector = 0;
      *(intVector+1) = 0;
      net_data->pkt_drv_int2 = 0;
    }
  }
}


static char fn[] = "A:\\README.TXT";

void fakeStat( void ) {

  // Set Media Check so that it reports the media changed to start.
  curr_unit->media_check_value = 0xff;

  // Stat the README.TXT file to force the BPB change.  This doesn't even
  // have to work, it just has to force DOS to look at the FAT and see
  // that the media changed.

  struct stat statbuf;
  fn[0] = TargetDriveLetter+64;
  stat(fn, &statbuf);
}



// doConnect
//
// Send a connect message to the server to see if it has the virtual
// hard drive that we want.  If it does, setup the device driver to
// take over packet handling.

void doConnect( void ) {

  if ( curr_unit->session != 0 ) {
    puts( "Error: A remote disk image is already connected." );
    return;
  }

  // If no drives are connected we zero out the net_data structure, except for
  // the first few bytes that are owned by the device driver and the statically
  // initialized ARP response.  Otherwise, the data structure has things that
  // need to be preserved.

  if ( net_data->connectedCount == 0 ) {
    //for (int i=12; i < sizeof(Net_data_t); i++) { ((uint8_t far *)net_data)[i] = 0; }
    for ( int i = offsetof(Net_data_t, pkt_drv_handle); i < offsetof(Net_data_t, arpRespEyeCatcher); i++ ) {
      ((uint8_t far *)net_data)[i] = 0;
    }
  }

  // Always clear out the unit specific data that we are going to touch.
  for (int i=0; i < sizeof(Unit_t); i++) { ((uint8_t far *)curr_unit)[i] = 0; }


  // If there are connected drives then the device driver is connected to the
  // packet driver.  We have to temporarily disconnect them it so we can use it.
  // (Consider making the pass-through packet driver required so that we don't
  // have to do this.)

  disconnectNetDriveFromPD( );

  // Setup the normal mTCP stack so we can send and receive UDP messages.
  if ( localInitStack( ) ) return;

  // From this point forward you have to call Utils::endStack( ) routine to
  // exit because we have the timer interrupt and Ctrl-Break interrupt hooked.
  // The function that called here will do that if we don't explicitly do it.


  // Resolve the server and get the next hop address for it.  The next hop
  // address gets cached in the unit data so that we don't have to worry about
  // resolving it in the driver.  This breaks if the path to the server
  // changes, but people generally don't alter their network topology while
  // things are running.
  //
  // This works by asking the IP code to fill in the destination Ethernet
  // address (the next hop) for a fake IP packet.  Only the destination field
  // needs to be set.  ARP resolution will happen and the next hop Ethernet
  // address will be given to us.

  if ( resolveServer( ) != 0 ) return;

  IpHeader i;
  Ip::copy( i.ip_dest, TargetServerAddr );

  clockTicks_t startTime = TIMER_GET_CURRENT( );

  while ( true ) {

    if ( checkUserExit( ) ) return;

    if ( Timer_diff( startTime, TIMER_GET_CURRENT( ) ) > TIMER_SECS_TO_TICKS( 5 ) ) {
      printf( "Error: ARP resolution for %u.%u.%u.%u failed.\n",
              TargetServerAddr[0], TargetServerAddr[1], TargetServerAddr[2], TargetServerAddr[3] );
      return;
    }

    EthAddr_t local_next_hop_mac;
    int rc = i.setDestEth( local_next_hop_mac );
    if ( rc == 0 ) {
      copyEth(curr_unit->next_hop_mac, local_next_hop_mac);
      break;
    }

    Utils::processPackets( );
  }

  if ( Verbose ) {
    printf( "Next hop address: %02X:%02X:%02X:%02X:%02X:%02X\n",
            curr_unit->next_hop_mac[0], curr_unit->next_hop_mac[1], curr_unit->next_hop_mac[2],
            curr_unit->next_hop_mac[3], curr_unit->next_hop_mac[4], curr_unit->next_hop_mac[5] );
  }



  // Next up ...  send a connect command to the server to estblish a session.

  OurPort = Udp::getUnusedCallbackPort( );
  Udp::registerCallback( OurPort, udpHandler );

  Sequence = rand( );
  Session = 0;

  EthAddr_t local_my_mac;
  Packet_get_addr( local_my_mac );

  // Setup the parts of the packet unique to this command
  ConnectPayload_t *p = (ConnectPayload_t *)&(OutgoingCmdPkt.payload);
  copyEth(p->macAddr, local_my_mac);
  uint16_t dosv = dosVersion( );
  sprintf(p->osString, "DOS %d.%d", (dosv & 0xff), (dosv >> 8));
  strcpy(p->remoteImage, TargetDriveName);

  p->blockSize = 512;
  if ( BlockDevice ) {
    p->clientType = 1;
  } else {
    p->clientType = 2;
  }


  // We include the terminating nul on the drive image name just to be consistent.
  int payloadLen = sizeof(EthAddr_t) + 2 + 2 + OS_STRING_MAXLEN + strlen(TargetDriveName) + 1;

  if ( sendMsgAndWait( Op_Connect, payloadLen, "Connect", 5 ) ) {
    return;
  }

  // We are done talking to the server in this program.  Now we need to
  // disconnect from the packet driver and hand it over to the device driver.
  localEndStack( );

  if ( ReceivedCmdPkt.Result != 0 ) {
    printf( "Error opening virtual hard drive: %s,\n  %s\n", TargetDriveName, ReceivedCmdPkt_OptPayload );
    return;
  }

  // Always keep the drive driver Session and Sequence variables in sync.
  // (These will be copied to the unit data before they change.)
  Session = ReceivedCmdPkt.Session;
  Sequence++;

  printf( "\nSession (%u) started for image \"%s\"\n", Session, TargetDriveName );


  // Populate net_data structures that are shared by all units:

  if (net_data->connectedCount == 0) {

    net_data->timeoutThreshold = TimeoutTicks;
    net_data->retries = TimeoutRetries;

    net_data->my_mtu = MyMTU;
    copyIp( net_data->my_ip, MyIpAddr );
    net_data->my_port = OurPort;
    copyEth( net_data->my_mac, local_my_mac );

    // Setup the prebuilt ARP packet.  Many of the fields are statically
    // initialized in the device driver.

    copyEth( net_data->prebuiltArpResponse.src, net_data->my_mac );
    copyEth( net_data->prebuiltArpResponse.arpHeader.sender_ha, net_data->my_mac );
    copyIp( net_data->prebuiltArpResponse.arpHeader.sender_ip, MyIpAddr );

  }


  // Populate data specific to the new drive letter
  // (next_hop_mac was set earlier.)

  copyIp( curr_unit->server_ip, TargetServerAddr );
  curr_unit->server_port = TargetServerPort;
  curr_unit->session = Session;
  curr_unit->sequence = Sequence;
  copyStr( curr_unit->remoteName, TargetDriveName, DRIVE_NAME_MAXLEN_DRVSIDE );


  Connect_Resp_t *connectResp = (Connect_Resp_t *)ReceivedCmdPkt_OptPayload;

  if ( BlockDevice ) {

    // Before we copy the BPB see if we need to fix it up for DOS 1.x 160K or 320K diskettes.
    // Our fake BPBs work for for all versions of DOS, except chkdsk on DOS 5.x and up fails
    // with an invalid media type error.

    if (connectResp->client_u.c1.bpb_u.bpb.bytesPerSector != 512) {
      if ( (connectResp->filesize32 == 160*1024ul) && (connectResp->client_u.c1.mediaDesc == 0xfe)) {
        printf( DOS_11_BPB_formatStr, 160 );
        memcpy(connectResp->client_u.c1.bpb_u.bpbBytes, &DOS_1_160KB, sizeof(BPB_t));
      } else if ( (connectResp->filesize32 == 320*1024ul) && (connectResp->client_u.c1.mediaDesc == 0xff)) {
        printf( DOS_11_BPB_formatStr, 320 );
        memcpy(connectResp->client_u.c1.bpb_u.bpbBytes, &DOS_1_320KB, sizeof(BPB_t));
      }
    }

    // Copy the BPB for this remote drive.
    for ( int i=0; i<sizeof(BPB_t); i++ ) {
      curr_unit->BPB[i] = connectResp->client_u.c1.bpb_u.bpbBytes[i];
    }

    // Prevent accidents and mark it read only even if the server is the one that
    // indicated it was read only.  This will keep writes from ever being sent.
    if ( (ReadOnly == true) || (connectResp->flags == 0x01) ) {
      curr_unit->readonly = 1;
    }

  } else {

    curr_unit->media_check_value = 0xff;
    curr_unit->readonly = 1;

  }


  // Set unit specific max readahead, readahead delay and max write size.
  // SLIP connections should not use read-ahead.

  char *slip = getenv( "MTCPSLIP" );
  if ( slip == NULL ) {

    // Set the readahead if it was requested.  (The default is 0 which is fine.)
    if ( readAheadParm == -1 ) {

      // readAheadParm not set; use a reasonable default

      if ( DetectedCPU == 0 ) {
        curr_unit->max_readahead = 4*2;   // 4KB (8 blocks) for slower machines
      } else if ( DetectedCPU == 1 ) {
        curr_unit->max_readahead = 4*2;   // 4KB (8 blocks) for faster machines
      } else if ( DetectedCPU == 2 ) {
        curr_unit->max_readahead = 8*2;   // 8KB (16 blocks) for even faster machines
      } else {
        curr_unit->max_readahead = 16*2;  // 16KB (32 blocks) for the fastest machines
      }

    } else {
      curr_unit->max_readahead = readAheadParm*2;
    }

    // curr_unit->readahead_delay = 0;
  }


  if ( BlockDevice ) {
    // The user specifies this in KB, we use blocks in the device driver.
    if ( maxWriteParm == -1 ) {
      curr_unit->max_write_size = 32 * 2;
    } else {
      curr_unit->max_write_size = maxWriteParm * 2;
    }
  }

  if ( CdromDevice ) {
    curr_unit->volume_size = connectResp->client_u.c2.blocks;
    copyBytes( curr_unit->leadout, connectResp->client_u.c2.leadout, 4 );
  };


  if ( Timer_modeDetector( ) == 2 ) {
    net_data->one_10th_ms = TIMER_8253_ONE_MS / 10;
  } else {
    net_data->one_10th_ms = TIMER_8253_ONE_MS / 5;
  }

  // If the user doesn't set a send delay, then we do it automatically.
  // If they set a delay, we keep that and never touch it.
  // If it is automatic and it's a fast CPU, set it to 0.5 milliseconds 
 
  doSetSendDelay( true );



  // Now we are fully initialized.  Enable the driver to process received packets.
  net_data->connectedCount++;
  connectNetDriveToPD( );



  if ( BlockDevice ) {

    // Set the media changed flag and do a fake operation against the FAT to get
    // DOS to notice the change and request the new BPB.
    fakeStat( );

    printf( "Drive size: %lu, Media descriptor byte from FAT: %02X\n",
            connectResp->filesize32, connectResp->client_u.c1.mediaDesc );

    if ( ReadOnly == true ) {
      puts( "Readonly option found, writes will be blocked by the device driver." );
    } else {

      switch ( connectResp->flags ) {

        case 0x01: {
          puts( "Warning: Read only image detected, writes will fail." );
          curr_unit->readonly = 1;
          break;
        }

        case 0x02:
        case 0x03: {
          puts( "Session write overlay is turned on; writes will not persist." );
          break;
        }
      }

    }

  } else {

    printf( "Drive size: %llu, blocks: %lu\n",
            connectResp->client_u.c2.filesize64, connectResp->client_u.c2.blocks );

  }

  printf( "\nNetDrive uses the packet driver at 0x%X, ", Utils::getPacketInt( ) );
  if ( SecondaryPDMsg == 0 ) {
    puts("pass-through packet driver not enabled." );
  } else if ( SecondaryPDMsg == 1 ) {
    printf("pass-through driver available at 0x%X\n", Utils::getPacketInt2() );
  }


  if ( BlockDevice ) {

    if ( ( readAheadParm == -1 ) || ( maxWriteParm == -1 ) ) {
      puts("");
    }

    printf("Max read-ahead: %uKB, Max write size: %uKB, Send Delay: %u.%ums%\n",
           curr_unit->max_readahead/2, curr_unit->max_write_size/2,
           net_data->pkt_send_delay/10, net_data->pkt_send_delay%10);

    if ( ( readAheadParm == -1 ) || ( maxWriteParm == -1 ) ) {
      puts("One of those values was auto selected or is a default.  Use the -mra, -mws\n"
           "and -sd options to set better values for this connected image.");
    }

  } else {

    printf( "Detected CPU class: %s, Max read-ahead set to: %u KB %s\n",
            CpuStrings[DetectedCPU], curr_unit->max_readahead/2,
            (readAheadParm == -1 ? "(Auto)" : "(Set by user)") );
  }

  return;
}



void loadStateFromDeviceDriver( void ) {
  copyIp(TargetServerAddr, curr_unit->server_ip);
  TargetServerPort = curr_unit->server_port;
  OurPort = net_data->my_port;
  Session = curr_unit->session;
  Sequence = curr_unit->sequence;
}


// doDisconnect
//
// Always ensure that the packet driver is disconnected cleanly, even if we
// can't make contact with the server.  (Telling the server that we
// disconnected is nice, but not critical.)

void doDisconnect( void ) {

  loadStateFromDeviceDriver( );

  // Temporarily disconnect the packet driver from the device driver so we can
  // send a message to the server.
  disconnectNetDriveFromPD( );


  // Disable this unit by setting the session to 0 and force DOS to notice
  // the disconnect.  (We have the session number in our global variable
  // and will use that for the message to the server.)
  curr_unit->session = 0;
  net_data->connectedCount--;
  if ( BlockDevice ) fakeStat( );
  puts( "Drive letter disconnected." );


  // Setup the normal mTCP stack so we can send and receive UDP messages.
  // Although this specific drive letter is now disconnected, there may be
  // other drive letters that are connected.  So if we fail here, reconnect
  // those if needed.

  if ( localInitStack( ) ) return;

  // From this point forward you have to call the Utils:endStack( ) routine to
  // exit because we have the timer interrupt hooked.

  Udp::registerCallback( OurPort, udpHandler );

  sendMsgAndWait( Op_Disconnect, 0, "disconnect", 5 );

  if ( RespReceived == false ) {
    puts( "(The drive letter is disconnected but the server may not know it.)" );
  } else {
    if ( ReceivedCmdPkt.Result == 0 ) {
      printf( "Server session (%u) ended\n", Session );
    } else {
      printf( "Server error trying to end session (%u): %s\n", Session, ReceivedCmdPkt_OptPayload );
      puts( "(Either way, the drive letter is disconnected.)" );
    }
  }


  // localEndStack( );
  // connectNetDriveToPD( );

}


// doMarkChkp
//
// Send a message to the server to mark a checkpoint. 

void doMarkChkp( void ) {

  loadStateFromDeviceDriver( );

  // Past this point if you error out you have to remember to reconnect the packet driver.
  disconnectNetDriveFromPD( );

  // Setup the normal mTCP stack so we can send and receive UDP messages.
  // If this fails always reconnect to the device driver.

  if ( localInitStack( ) ) return;

  // From this point forward you have to call Utils::endStack( ) routine to
  // exit because we have the timer interrupt and Ctrl-Break interrupt hooked.

  Udp::registerCallback( OurPort, udpHandler );

  // Setup the parts of the packet unique to this command
  // Do not transmit the tag with the trailing nul char; it is not needed.
  strcpy((char *)(&OutgoingCmdPkt.payload), Tag);
  sendMsgAndWait( Op_Mark_Chkp, strlen(Tag), "mark checkpoint", 5 );


  // If sendMsgAndWait fails or times out there isn't much to do.
  // No matter what happens (timeout, fail or success) we are going
  // to reconnect the packet driver.

  if ( RespReceived == true ) {
    // If we get a response always advance the sequence number and keep it
    // in sync with the device driver.
    Sequence++;
    curr_unit->sequence = Sequence;
    if ( ReceivedCmdPkt.Result == 0 ) {
      puts( "Checkpoint marked" );
    } else {
      printf( "Server error: %s\n", ReceivedCmdPkt_OptPayload );
    }
  }

  // localEndStack( );
  // connectNetDriveToPD( );

}



// doGotoChkp
//
// Send a message to the server to go back to a checkpoint.  Whether the
// checkpoint is found or not DOS will be forced to recognize a media change.

void doGotoChkp( void ) {

  printf(
    "Jumping back to a checkpoint will cause you to lose all of the\n"
    "writes that are newer than that checkpoint.  Are you sure?\n\n"
    "Type \"yes\" to confirm -> " );

  char answer[6];
  fgets(answer, 5, stdin);
  puts("");
  if ( stricmp(answer, "yes\n") != 0 ) {
    puts("You didn't answer with \"yes\" ... not doing it.");
    return;
  }

  loadStateFromDeviceDriver( );

  // Past this point if you error out you have to remember to reconnect the packet driver.
  disconnectNetDriveFromPD( );

  // Disable this unit temporarily by setting the session to 0, which causes
  // the driver to use the tiny RAM disk BPB.  Then call fakeStat to get DOS
  // to pick up the change.  (Newer DOS doesn't need the BPB change and
  // fakeStat step but DOS 2.x does.)

  curr_unit->session = 0;
  fakeStat( );

  // Setup the normal mTCP stack so we can send and receive UDP messages.
  // If this fails undo what we did and reconnect to the device driver.

  // Special handling - just can't let main clean this up.
  if ( localInitStack( ) ) {
    curr_unit->session = Session;
    connectNetDriveToPD( );
    fakeStat( );
    return;
  }

  // From this point forward you have to call Utils::endStack( ) routine to
  // exit because we have the timer interrupt and Ctrl-Break interrupt hooked.


  Udp::registerCallback( OurPort, udpHandler );

  // Setup the parts of the packet unique to this command
  // Do not transmit the tag with the trailing nul char; it is not needed.

  // Record format:
  //   1 byte  Type (0 for string, 1 for TagNum)
  //   1 byte  Delete mark too (true or false)
  //   2 bytes TagNum
  //   n bytes TagString

  typedef struct {
    uint8_t  type;
    uint8_t  delMarker;
    uint16_t tagNum;
    char     tag[TAG_MAXLEN];
  } goto_cp_msg;

  goto_cp_msg *msg = (goto_cp_msg *)(&OutgoingCmdPkt.payload);

  int len = 0;
  if ( TagNum == 0 ) {
    msg->type = 0;
    msg->tagNum = 0;
    strcpy(msg->tag, Tag);
    len = strlen(Tag) + 4;
  } else {
    msg->type = 1;
    msg->tagNum = TagNum;
    len = 4;
  }

  msg->delMarker = (TagDelMarker == true);


  puts( "This operation can take a long time if your journal file is large.\n"
        "Please be patient.\n" );

  // If sendMsgAndWait fails or times out there isn't much to do.
  // No matter what happens (timeout, fail or success) we are going
  // to reconnect the packet driver.

  int sendRc = sendMsgAndWait( Op_Goto_Chkp, len, "goto checkpoint", 10 );

  if ( sendRc == 0 ) {

    if ( RespReceived == true ) {
      // If we get a response always advance the sequence number and keep it
      // in sync with the device driver.
      Sequence++;
      curr_unit->sequence = Sequence;
      if ( ReceivedCmdPkt.Result == 0 ) {
        printf( "Successful: %s\n", ReceivedCmdPkt_OptPayload );
      } else {
        printf( "Server error: %s\n", ReceivedCmdPkt_OptPayload );
      }
    }

  } else if ( sendRc == 2 ) {
    puts( "\nIf the journal file is large the server might still be working so please\n"
          "wait for the drive to come ready, then check to see if the goto_cp worked\n"
          "before trying it again." );
  }

  localEndStack( );

  // Reconnect the packet driver to the device driver if there are any connected
  // drives remaining.

  // Restore the session number and force another media change.
  curr_unit->session = Session;
  connectNetDriveToPD( );
  fakeStat( );
}


void doListChkp( void ) {

  loadStateFromDeviceDriver( );

  // Past this point if you error out you have to remember to reconnect the packet driver.
  disconnectNetDriveFromPD( );

  // Setup the normal mTCP stack so we can send and receive UDP messages.
  // If this fails always reconnect to the device driver.

  if ( localInitStack( ) ) return;

  // From this point forward you have to call Utils::endStack( ) routine to
  // exit because we have the timer interrupt and Ctrl-Break interrupt hooked.

  Udp::registerCallback( OurPort, udpHandler );


  // The server might have a lot of data to return to us; more than fits in
  // a single packet.  Assume the server will generate a list once when
  // we make this call and cache it.  Tell the server how big our buffer is
  // and what line number we want.  The server will send lines.  Keep calling
  // until we get all of the data.

  typedef struct {
    uint16_t startLine;
    uint16_t bufferSize;
  } list_cp_req_msg;

  list_cp_req_msg *req = (list_cp_req_msg *)(&OutgoingCmdPkt.payload);

  typedef struct {
    uint8_t moreData;
    uint16_t linesSent;
  } list_cp_resp_msg;

  list_cp_resp_msg *resp = (list_cp_resp_msg *)(ReceivedCmdPkt_OptPayload);

  uint16_t startLine = 0;

  while (1) {

    req->startLine = startLine;
    req->bufferSize = MAX_PAYLOAD_LEN;
    req->bufferSize = 200;

    sendMsgAndWait( Op_List_Chkp, 4, "list checkpoint", 5 );

    // If sendMsgAndWait fails we could retry, but it's not worth the hassle.
    // Just tell the user to try again if they need to.

    if ( RespReceived == true ) {
      // If we get a response always advance the sequence number and keep it
      // in sync with the device driver.
      Sequence++;
      curr_unit->sequence = Sequence;
      if ( ReceivedCmdPkt.Result == 0 ) {
        // The response message is not terminated, but our receive buffer
        // was initialized with nulls so we'll be ok.
        printf( "%s", ReceivedCmdPkt_OptPayload + sizeof(list_cp_resp_msg) );
      } else {
        printf( "Server error: %s\n", ReceivedCmdPkt_OptPayload );
        break;
      }
    } else {
      puts( "Timeout waiting for the checkpoint list - please try again." );
      break;
    }

    if ( resp->moreData == 0 ) break;
    if ( checkUserExit() ) break;

    startLine += resp->linesSent;

  } // end while

  // localEndStack( );
  // connectNetDriveToPD( );
}

void doSetReadAhead( ) {
  int currentReadAheadKB = curr_unit->max_readahead / 2;
  printf("ReadAhead was %uKB, setting to %uKB\n", currentReadAheadKB, readAheadParm);
  curr_unit->max_readahead = readAheadParm*2;
}

void doSetMaxWriteSize( ) {
  int currentMaxWriteSizeKB = curr_unit->max_write_size / 2;
  printf("Max write size was %uKB, setting to %uKB\n", currentMaxWriteSizeKB, maxWriteParm);
  curr_unit->max_write_size = maxWriteParm*2;
}


void doSetSendDelay( bool silent ) {

  if ( UserSendDelay == 0xffff ) {

    if ( DetectedCPU < 3 ) {
      // Automatic
      net_data->user_send_delay = UserSendDelay;
      net_data->pkt_send_delay = 0;
      if ( silent == false ) printf("Send delay set to auto.\n");
    } else {
      // The user didn't force it but we are going to force it to something
      // safe because they may not know to.
      net_data->user_send_delay = 5;
      net_data->pkt_send_delay = 5;
      if ( silent == false ) printf("Send delay: fast CPU detected, send delay set to %u.%ums.\n",
          net_data->pkt_send_delay/10, net_data->pkt_send_delay%10);
    }

  } else {
    // The user forced it to a value.
    net_data->user_send_delay = UserSendDelay;
    net_data->pkt_send_delay = UserSendDelay;
    if ( silent == false ) printf("Send delay forced to %u.%ums.\n",
          net_data->pkt_send_delay/10, net_data->pkt_send_delay%10);
  }


}


char *HelpText = 
  "netdrive [-v] <command> <parameters>\n"
  "\n"
  "Commands:\n"
  "  connect <ipaddr:port> <image_name> <N:> [connect options]\n"
  "  disconnect <N:>\n"
  "  status\n"
  "\n"
  "Checkpoint commands: (Available on journaled drive images)\n"
  "  list_cp <N:>\n"
  "  mark_cp <N:> <tag>\n"
  "  goto_cp <N:> -tag <tag> or -num <cp_num> [-del_marker]\n"
  "\n"
  "<N:> is NetDrive drive letter, such as C:, D: or E: .\n"
  "\n"
  "Connect, Disconnect, and Status can be abbreviated as \"c\", \"d\", or \"s\".\n"
  "Use the \"morehelp\" command for more connect options and advanced commands.\n";

char *ExtendedHelp =

"Connect options and advanced commands:\n"
"\n"
"  connect <ipaddr:port> <image_name> <N:> [connect options]\n"
"\n"
"  -ro       Treat the drive as read-only (overrides what the server says)\n"
"  -mra <n>  Set read-ahead for the drive in KB (range 0 to 64)\n"
"  -mws <n>  Set max write size for the drive in KB (range 1 to 32)\n"
"  -sd <n>   Set back-to-back packet send delay. Use \"auto\" or milliseconds\n"
"            in the range 0.0 to 15.9. (The fractional part is required.)\n"
"\n"
"These commands change connect options after a drive is already connected.\n"
"\n"
"  set_max_ra <N:> <n>       Set max read-ahead (similar to -mra above)\n"
"  set_max_ws <N:> <n>       Set max write size (similar to -mws above) \n"
"  set_send_delay <N:> <n>   Set send delay (similar to -sd above)\n"
"\n"
"Setting the max write size or send delay is ignored for CDROM devices.\n";



void usage( ) {
  puts( HelpText );
  exit( 1 );
}



void parseSendDelay( const char *s ) {
  if ( stricmp( s, "auto" ) == 0 ) {
    UserSendDelay = -1;
  } else {

    UserSendDelay = 0;

    int decimalState = 0;

    while ( *s ) {
      if ( *s == '.' ) {
        if (decimalState > 0 ) {
          usage( );
        }
        decimalState = 1;
      } else if ( (*s < '0') | (*s > '9') ) {
        usage( );
      } else {
        if ( decimalState < 2 ) {
          UserSendDelay = UserSendDelay * 10;
          UserSendDelay = UserSendDelay + *s - '0';
          if (decimalState == 1 ) {
            decimalState = 2;
          }
        }
      }

      s++;
    }

    if (decimalState < 2) UserSendDelay = UserSendDelay * 10;

    if ( UserSendDelay > 159 ) usage( );
  }
}


void getDriveNumber( const char *s ) {

  if (s[1] != ':' || s[2] != 0) usage( );

  if ((s[0] >= 'A' && s[0] <= 'Z')) {
    TargetDriveLetter = s[0] - 'A' + 1;
  } else if ((s[0] >= 'a' && s[0] <= 'z')) {
    TargetDriveLetter = s[0] - 'a' + 1;
  }

  if ( TargetDriveLetter == 0 ) usage( );
  return;
}


const char *TagNameTooLong = "The tag name is too long.\n";

void parseArgs( int argc, char *argv[] ) {

  if ( argc == 1 ) usage( );

  int argIndex = 1;

  if ( stricmp(argv[argIndex], "-v") == 0 ) {
    Verbose = 1;
    argIndex++;
  }

  if ( (argc - argIndex) == 0 ) usage( );

  if ( (stricmp(argv[argIndex], "connect") == 0) || (stricmp(argv[argIndex], "c") == 0) ) {

    argIndex++;

    if ( (argc - argIndex) < 3 ) usage( );

    int j=0;
    bool colonFound = false;
    while ( argv[argIndex][j] != 0 ) {
      if ( argv[argIndex][j] != ':' ) {
        if ( j < (SERVER_NAME_MAXLEN-1) ) TargetServerAddrName[j] = argv[argIndex][j];
      } else {
        TargetServerAddrName[j] = 0;
        colonFound = true;
        j++;
        TargetServerPort = atoi(argv[argIndex]+j);
      }
      j++;
    }
    if ( colonFound == false ) usage( );

    argIndex++;

    if ( strlen(argv[argIndex]) < DRIVE_NAME_MAXLEN ) {
      strcpy( TargetDriveName, argv[argIndex]);
    } else {
      puts( "The remote drive name is too long.\n" );
      usage( );
    }

    argIndex++;

    getDriveNumber( argv[argIndex] );

    argIndex++;

    Operation = 1;

    // End of positional parameters

    while ( argIndex < argc ) {

      if ( stricmp( argv[argIndex], "-ro" ) == 0 ) {
        ReadOnly = true;
      } else if ( stricmp( argv[argIndex], "-mra" ) == 0 ) {
        if ( ++argIndex == argc ) usage( );
        readAheadParm = atoi(argv[argIndex]);
        if ( readAheadParm < 0 || readAheadParm > 64 ) usage( );
      } else if ( stricmp( argv[argIndex], "-mws" ) == 0 ) {
        if ( ++argIndex == argc ) usage( );
        maxWriteParm = atoi(argv[argIndex]);
        if ( maxWriteParm < 1 || maxWriteParm > 32 ) usage( );
      } else if ( stricmp( argv[argIndex], "-sd" ) == 0 ) {
        if ( ++argIndex == argc ) usage( );
        parseSendDelay( argv[argIndex] );
      } else usage( );

      argIndex++;
    }

  }

  else if ( (stricmp(argv[argIndex], "disconnect") == 0) || (stricmp(argv[argIndex], "d") == 0) ) {
    argIndex++;
    if ( (argc - argIndex) < 1 ) usage( );
    getDriveNumber( argv[argIndex] );
    Operation = 2;
  }

  else if ( (stricmp(argv[argIndex], "status") == 0) || (stricmp(argv[argIndex], "s") == 0) ) {
    argIndex++;
    if ( argIndex != argc ) getDriveNumber( argv[argIndex] );
    Operation = 3;
  }

  else if ( stricmp( argv[argIndex], "mark_cp" ) == 0 ) {
    argIndex++;
    if ( (argc - argIndex) < 2 ) usage( );
    getDriveNumber( argv[argIndex] );
    argIndex++;
    if ( strlen(argv[argIndex]) < TAG_MAXLEN ) {
      strcpy(Tag, argv[argIndex]);
    } else {
      puts( TagNameTooLong );
      usage( );
    }
    Operation = 4;
  }

  else if ( stricmp( argv[argIndex], "goto_cp" ) == 0 ) {
    argIndex++;
    if ( (argc - argIndex) < 3 ) usage( );
    getDriveNumber( argv[argIndex] );
    argIndex++;

    if ( stricmp(argv[argIndex], "-tag") == 0 ) {
      argIndex++;
      if ( strlen(argv[argIndex]) < TAG_MAXLEN ) {
        strcpy(Tag, argv[argIndex]);
        argIndex++;
      } else {
        puts( TagNameTooLong );
        usage( );
      }
    } else if ( stricmp(argv[argIndex], "-num") == 0 ) {
      argIndex++;
      TagNum = atoi( argv[argIndex] );
      argIndex++;
      if ( TagNum < 0 ) {
        puts( "Bad checkpoint number\n" );
        usage( );
      }
    } else {
      usage( );
    }

    if ( (argc - argIndex) > 0 ) {
      if ( stricmp(argv[argIndex], "-del_marker") == 0 ) {
        TagDelMarker = true;
      } else {
        usage( );
      }
    }

    Operation = 5;
  }

  else if ( stricmp( argv[argIndex], "list_cp" ) == 0 ) {
    argIndex++;
    if ( (argc - argIndex) < 1 ) usage( );
    getDriveNumber( argv[argIndex] );
    Operation = 6;
  }

  else if ( stricmp( argv[argIndex], "set_max_ra" ) == 0 ) {
    argIndex++;
    if ( (argc - argIndex) < 2 ) usage( );
    getDriveNumber( argv[argIndex] );
    argIndex++;
    Operation = 7;
    readAheadParm = atoi(argv[argIndex]);
    if ( readAheadParm < 0 || readAheadParm > 64 ) usage( );
  }

  else if ( stricmp( argv[argIndex], "set_max_ws" ) == 0 ) {
    argIndex++;
    if ( (argc - argIndex) < 2 ) usage( );
    getDriveNumber( argv[argIndex] );
    argIndex++;
    Operation = 8;
    maxWriteParm = atoi(argv[argIndex]);
    if ( maxWriteParm < 1 || maxWriteParm > 32 ) usage( );
  }

  else if ( stricmp( argv[argIndex], "set_send_delay" ) == 0 ) {
    argIndex++;
    if ( (argc - argIndex) < 2 ) usage( );
    getDriveNumber( argv[argIndex] );
    argIndex++;
    Operation = 9;
    parseSendDelay( argv[argIndex] );
  }

  else if ( stricmp( argv[argIndex], "morehelp" ) == 0 ) {
    puts( ExtendedHelp );
    exit( 0 );
  }

  else {
    usage( );
  }

}

