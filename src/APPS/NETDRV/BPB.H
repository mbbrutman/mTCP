

#ifndef _BPB_H
#define _BPB_H


#include "types.h"

#pragma pack (1)

// For small drives totalSectors is 65535 or less.  For large drives set it
// to zero and use hugeSectors.
//
// Suggested DOS 2 geometries:
//   512 *  1 * 4096 = 2MB (approx)
//   512 *  2 * 4096 = 4MB
//   512 *  4 * 4096 = 8MB
//   512 *  8 * 4096 = 16MB
//   512 * 16 * 4096 = 32MB


typedef struct {
  uint16_t   bytesPerSector;         // Set to 512 to be like a hard drive.
  uint8_t    sectorsPerCluster;      // Actually signed so the max is 64.
  uint16_t   reservedSectors;        // Usually just 1 for the boot sector?
  uint8_t    fatTables;              // Set to 1.
  uint16_t   rootDirEntries;         // Set to 128?
  uint16_t   totalSectors;
  uint8_t    mediaDesc;              // Set to F8
  uint16_t   fatSectors;             // What's a good rule of thumb here?
  uint16_t   sectorsPerTrack;        // DOS 2: Optional, not used by DOS
  uint16_t   heads;                  // DOS 2: Optional, not used by DOS
  union {
    struct {
    uint16_t hiddenSectorsSmall;     // DOS 2 DOS 3: Optional: Two bytes for hidden sectors
    uint16_t notPresent;             // Nothing here; do not touch.  Not yours.
    } smallDos;
    struct {
      uint32_t hiddenSectorsLarge;   // DOS 4+
      uint32_t hugeSectors;          // DOS 4+ If totalSectors is 0 use this.
    } largeDos;
  } u;
} BPB_t;


#endif
