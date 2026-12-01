SECTIONS {
    . = 0x0;
    .ctx : {
        *(.ctx)
    }
    . = ALIGN(64);
    .text : {
        *(.text*)
    }
    . = ALIGN(16);
    .rodata : {
        *(.rodata*)
    }
    . = ALIGN(16);
    .data : {
        *(.data*)
        *(.bss*)
    }
    /DISCARD/ : {
        *(.comment*)
        *(.eh_frame*)
        *(.note*)
    }
}
