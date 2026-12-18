/*

   mTCP Packet2.cpp
   Copyright (C) 2005-2026 Michael B. Brutman (mbbrutman@gmail.com)
   mTCP web page: http://www.brutman.com/mTCP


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


   Description: Packet driver buffer management and packet driver
     interface code.
*/

#include <dos.h>
#include <stdio.h>

#include "packet.h"


// The magic receiver function.
//
// This is the function called by the packet driver when it receives a packet.
// There are actually two calls; one call to get a buffer for the new packet
// and one call to tell us when the packet has been copied into the buffer.
//
// If no buffers are available or the incoming packet is bigger than our buffer
// size then tell the packet driver to drop the packet.  Otherwise, provide
// the address of the next Buffer to use.
//
// Once the second call is made a new buffer is available to use for processing.
// It is added to the the end of the ring buffer.
//
// This function is in a separate compilation unit because it requires the
// use of the -zu compiler option, and that causes some code bloat if other
// functions are forced to use it.


// Variables defined in PACKET.CPP that we need to see here.

extern uint8_t *Buffer[ PACKET_RB_SIZE ];
extern uint16_t Buffer_len[ PACKET_RB_SIZE ];
extern uint8_t  *Buffer_fs[ PACKET_BUFFERS ];
extern uint8_t   Buffer_fs_index;
extern uint8_t  *Buffer_packetBeingCopied;


extern "C" void far * far receiver( uint16_t handle, uint16_t ax, uint16_t cx );
#pragma aux receiver loadds parm [bx] [ax] [cx] modify exact [] value [es di];
extern "C" void far * far receiver( uint16_t handle, uint16_t ax, uint16_t cx ) {

  void far *rc = NULL;

  if ( ax == 0 ) {

    #ifdef TORTURE_TEST_PACKET_LOSS
    if ( (cx>PACKET_BUFFER_LEN) || (Buffer_fs_index == 0) || ((rand() % TORTURE_TEST_PACKET_LOSS) == 0 )) {
    #else
    if ( (cx>PACKET_BUFFER_LEN) || (Buffer_fs_index == 0) ) {
    #endif

      Packets_dropped++;
    }
    else {
      Buffer_fs_index--;
      Buffer_packetBeingCopied = Buffer_fs[ Buffer_fs_index ];
      rc = MK_FP( FP_SEG( Buffer_fs[ Buffer_fs_index ] ),
                  FP_OFF( Buffer_fs[ Buffer_fs_index ] ) );
    }
  }
  else {
    Packets_received++;
    Buffer[ Buffer_next ] = Buffer_packetBeingCopied;
    Buffer_len[Buffer_next] = cx;

    #ifdef PACKET_TIMESTAMPS
    Buffer_ts[ Buffer_next ].coordinatedTime = CoordinatedTime;
    Buffer_ts[ Buffer_next ].ticks = FastTicks;
    #endif


    Buffer_next++;
    if ( Buffer_next == PACKET_RB_SIZE ) Buffer_next = 0;


    if (Buffer_lowFreeCount > Buffer_fs_index ) {
      Buffer_lowFreeCount = Buffer_fs_index;
    }
  }

  return rc;

}

