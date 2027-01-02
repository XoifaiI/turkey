/*
 * mldsa_neon.S - ML-DSA (FIPS 204) polynomial arithmetic, rounding, packing and sampling for
 * ARMv8-A NEON (MIT OR Apache-2.0).
 *
 * No secrets are written to the stack: ntt and invntt only save the caller's d8..d11, and only
 * verify_w1_g95232 and verify_w1_g261888 (public inputs) use a 256 B buffer, wiped.
 */

#include "arm64_asm_abi.inc"

.arch armv8-a
TURKEY_ASM_RODATA
.p2align 4
TURKEY_ASM_LOCAL(ntt_p1):
    .word           0,    -3572223,     3765607,     3761513
    .word           0,  -915382907,   964937599,   963888510
    .word    -3201494,    -2883726,    -3145678,    -3201430
    .word  -820383522,  -738955404,  -806080660,  -820367122
    .word     -601683,     3542485,     2682288,     2129892
    .word  -154181397,   907762539,   687336873,   545785280
    .word     3764867,    -1005239,      557458,    -1221177
    .word   964747974,  -257592709,   142848732,  -312926867
.p2align 4
TURKEY_ASM_LOCAL(ntt_p2):
    .word    -3370349,     3602218,     3182878,           0
    .word  -863652652,   923069133,   815613168,           0
    .word     3073009,     1277625,    -2635473,     3852015
    .word   787459213,   327391679,  -675340520,   987079667
    .word        1753,    -2659525,     2660408,      -59148
    .word      449207,  -681503850,   681730119,   -15156688
    .word    -1935420,    -1455890,    -1780227,     2772600
    .word  -495951789,  -373072124,  -456183549,   710479343
    .word    -4063053,     2740543,    -3586446,           0
    .word -1041158200,   702264730,  -919027554,           0
    .word     4183372,    -3222807,    -3121440,     -274060
    .word  1071989969,  -825844983,  -799869667,   -70227934
    .word     1182243,      636927,    -3956745,    -3284915
    .word   302950022,   163212680, -1013916752,  -841760171
    .word       87208,    -3965306,    -2296397,    -3716946
    .word    22347069, -1016110510,  -588452222,  -952468207
    .word     2663378,    -3110818,     2101410,           0
    .word   682491182,  -797147778,   538486762,           0
    .word     2508980,     2028118,     1937570,    -3815725
    .word   642926661,   519705671,   496502727,  -977780347
    .word      -27812,     1009365,    -1979497,    -3956944
    .word    -7126831,   258649997,  -507246529, -1013967746
    .word      822541,    -2454145,     1596822,    -3759465
    .word   210776307,  -628875181,   409185979,  -963363710
    .word    -1674615,     3704823,     1159875,           0
    .word  -429120452,   949361686,   297218217,           0
    .word     2811291,    -2983781,    -1109516,     4158088
    .word   720393920,  -764594519,  -284313712,  1065510939
    .word    -1685153,     2678278,    -3551006,     -250446
    .word  -431820817,   686309310,  -909946047,   -64176841
    .word    -3410568,    -3768948,      635956,    -2455377
    .word  -873958779,  -965793731,   162963861,  -629190881
    .word    -3524442,      394148,      928749,           0
    .word  -903139016,   101000509,   237992130,           0
    .word     1528066,      482649,     1148858,    -2962264
    .word   391567239,   123678909,   294395108,  -759080783
    .word    -4146264,     2192938,     2387513,     -268456
    .word -1062481036,   561940831,   611800717,   -68791907
    .word    -1772588,    -1727088,    -3611750,    -3180456
    .word  -454226054,  -442566669,  -925511710,  -814992530
    .word     -434125,     1095468,    -3506380,           0
    .word  -111244624,   280713909,  -898510625,           0
    .word     -565603,      169688,     2462444,    -3334383
    .word  -144935890,    43482586,   631001801,  -854436357
    .word     3747250,     1239911,     3195676,     1254190
    .word   960233614,   317727459,   818892658,   321386456
    .word     2296099,    -3838479,     2642980,      -12417
    .word   588375860,  -983611064,   677264190,    -3181859
    .word      676590,     2071829,    -4018989,           0
    .word   173376332,   530906624, -1029866791,           0
    .word    -4166425,    -3488383,     1987814,    -3197248
    .word -1067647297,  -893898890,   509377762,  -819295484
    .word     2998219,      -89301,    -1354892,    -1310261
    .word   768294260,   -22883400,  -347191365,  -335754661
    .word      141835,     2513018,      613238,    -2218467
    .word    36345249,   643961400,   157142369,  -568482643
    .word    -1335936,     3241972,     2156050,           0
    .word  -342333886,   830756018,   552488273,           0
    .word     1736313,      235407,    -3250154,     3258457
    .word   444930577,    60323094,  -832852657,   834980303
    .word     -458740,     4040196,     2039144,     -818761
    .word  -117552223,  1035301089,   522531086,  -209807681
    .word    -1921994,    -3472069,    -1879878,    -2178965
    .word  -492511373,  -889718424,  -481719139,  -558360247
    .word    -3227876,     3415069,     1759347,           0
    .word  -827143915,   875112161,   450833045,           0
    .word    -2579253,     1787943,    -2391089,    -2254727
    .word  -660934133,   458160776,  -612717067,  -577774276
    .word    -1623354,    -2374402,      586241,      527981
    .word  -415984810,  -608441020,   150224382,   135295244
    .word     2105286,    -2033807,    -1179613,    -2743411
    .word   539479988,  -521163479,  -302276083,  -702999655
    .word     1714295,     -817536,    -3574466,           0
    .word   439288460,  -209493775,  -915957677,           0
    .word     3482206,    -4182915,    -1300016,    -2362063
    .word   892316032, -1071872863,  -333129378,  -605279149
    .word    -1476985,     2491325,      507927,     -724804
    .word  -378477722,   638402564,   130156402,  -185731180
    .word     1994046,    -1393159,    -1187885,    -1834526
    .word   510974714,  -356997292,  -304395785,  -470097680
    .word     2453983,     3756790,    -1935799,           0
    .word   628833668,   962678241,  -496048908,           0
    .word    -1317678,     2461387,     3035980,      621164
    .word  -337655269,   630730945,   777970524,   159173408
    .word    -3033742,     2647994,    -2612853,      749577
    .word  -777397036,   678549029,  -669544140,   192079267
    .word     -338420,     3009748,     4148469,    -4022750
    .word   -86720197,   771248568,  1063046068, -1030830548
    .word     1460718,    -1716988,    -3950053,           0
    .word   374309300,  -439978542, -1012201926,           0
    .word     3901472,    -1226661,     2925816,     3374250
    .word   999753034,  -314332144,   749740976,   864652284
    .word     3980599,    -1615530,     1665318,     1163598
    .word  1020029345,  -413979908,   426738094,   298172236
    .word     2569011,     1723229,     2028038,    -3369273
    .word   658309618,   441577800,   519685171,  -863376927
    .word     -642628,    -2897314,     3192354,           0
    .word  -164673562,  -742437332,   818041395,           0
    .word     1356448,    -2775755,     2683270,    -2778788
    .word   347590090,  -711287812,   687588511,  -712065019
    .word     3994671,    -1370517,     3363542,      545376
    .word  1023635298,  -351195274,   861908357,   139752717
    .word      -11879,     3020393,      214880,     -770441
    .word    -3043996,   773976352,    55063046,  -197425671
    .word    -3585098,      556856,     3870317,           0
    .word  -918682129,   142694469,   991769559,           0
    .word    -3467665,     2312838,     -653275,     -459163
    .word  -888589898,   592665232,  -167401858,  -117660617
    .word     3105558,      508145,      860144,      140244
    .word   795799901,   130212265,   220412084,    35937555
    .word    -1103344,     -553718,     3430436,    -1514152
    .word  -282732136,  -141890356,   879049958,  -388001774
    .word     2815639,     2917338,     1853806,           0
    .word   721508096,   747568486,   475038184,           0
    .word      348812,     -327848,     1011223,    -2354215
    .word    89383150,   -84011120,   259126110,  -603268097
    .word    -2185084,     2358373,    -3014420,     2926054
    .word  -559928242,   604333585,  -772445769,   749801963
    .word     3123762,    -2193087,    -1716814,     -392707
    .word   800464680,  -561979013,  -439933955,  -100631253
    .word     2283733,     3345963,     1858416,           0
    .word   585207070,   857403734,   476219497,           0
    .word    -3818627,    -1922253,    -2236726,     1744507
    .word  -978523985,  -492577742,  -573161516,   447030292
    .word     -303005,    -3974485,     1900052,     1054478
    .word   -77645096, -1018462631,   486888731,   270210213
    .word     3531229,    -3773731,     -781875,     -731434
    .word   904878186,  -967019376,  -200355636,  -187430119
.p2align 4
TURKEY_ASM_LOCAL(invntt_p1):
    .word      731434,      781875,     3773731,    -3531229
    .word   187430119,   200355636,   967019376,  -904878186
    .word    -1054478,    -1900052,     3974485,      303005
    .word  -270210213,  -486888731,  1018462631,    77645096
    .word    -1744507,     2236726,     1922253,     3818627
    .word  -447030292,   573161516,   492577742,   978523985
    .word    -1858416,    -3345963,    -2283733,           0
    .word  -476219497,  -857403734,  -585207070,           0
    .word      392707,     1716814,     2193087,    -3123762
    .word   100631253,   439933955,   561979013,  -800464680
    .word    -2926054,     3014420,    -2358373,     2185084
    .word  -749801963,   772445769,  -604333585,   559928242
    .word     2354215,    -1011223,      327848,     -348812
    .word   603268097,  -259126110,    84011120,   -89383150
    .word    -1853806,    -2917338,    -2815639,           0
    .word  -475038184,  -747568486,  -721508096,           0
    .word     1514152,    -3430436,      553718,     1103344
    .word   388001774,  -879049958,   141890356,   282732136
    .word     -140244,     -860144,     -508145,    -3105558
    .word   -35937555,  -220412084,  -130212265,  -795799901
    .word      459163,      653275,    -2312838,     3467665
    .word   117660617,   167401858,  -592665232,   888589898
    .word    -3870317,     -556856,     3585098,           0
    .word  -991769559,  -142694469,   918682129,           0
    .word      770441,     -214880,    -3020393,       11879
    .word   197425671,   -55063046,  -773976352,     3043996
    .word     -545376,    -3363542,     1370517,    -3994671
    .word  -139752717,  -861908357,   351195274, -1023635298
    .word     2778788,    -2683270,     2775755,    -1356448
    .word   712065019,  -687588511,   711287812,  -347590090
    .word    -3192354,     2897314,      642628,           0
    .word  -818041395,   742437332,   164673562,           0
    .word     3369273,    -2028038,    -1723229,    -2569011
    .word   863376927,  -519685171,  -441577800,  -658309618
    .word    -1163598,    -1665318,     1615530,    -3980599
    .word  -298172236,  -426738094,   413979908, -1020029345
    .word    -3374250,    -2925816,     1226661,    -3901472
    .word  -864652284,  -749740976,   314332144,  -999753034
    .word     3950053,     1716988,    -1460718,           0
    .word  1012201926,   439978542,  -374309300,           0
    .word     4022750,    -4148469,    -3009748,      338420
    .word  1030830548, -1063046068,  -771248568,    86720197
    .word     -749577,     2612853,    -2647994,     3033742
    .word  -192079267,   669544140,  -678549029,   777397036
    .word     -621164,    -3035980,    -2461387,     1317678
    .word  -159173408,  -777970524,  -630730945,   337655269
    .word     1935799,    -3756790,    -2453983,           0
    .word   496048908,  -962678241,  -628833668,           0
    .word     1834526,     1187885,     1393159,    -1994046
    .word   470097680,   304395785,   356997292,  -510974714
    .word      724804,     -507927,    -2491325,     1476985
    .word   185731180,  -130156402,  -638402564,   378477722
    .word     2362063,     1300016,     4182915,    -3482206
    .word   605279149,   333129378,  1071872863,  -892316032
    .word     3574466,      817536,    -1714295,           0
    .word   915957677,   209493775,  -439288460,           0
    .word     2743411,     1179613,     2033807,    -2105286
    .word   702999655,   302276083,   521163479,  -539479988
    .word     -527981,     -586241,     2374402,     1623354
    .word  -135295244,  -150224382,   608441020,   415984810
    .word     2254727,     2391089,    -1787943,     2579253
    .word   577774276,   612717067,  -458160776,   660934133
    .word    -1759347,    -3415069,     3227876,           0
    .word  -450833045,  -875112161,   827143915,           0
    .word     2178965,     1879878,     3472069,     1921994
    .word   558360247,   481719139,   889718424,   492511373
    .word      818761,    -2039144,    -4040196,      458740
    .word   209807681,  -522531086, -1035301089,   117552223
    .word    -3258457,     3250154,     -235407,    -1736313
    .word  -834980303,   832852657,   -60323094,  -444930577
    .word    -2156050,    -3241972,     1335936,           0
    .word  -552488273,  -830756018,   342333886,           0
    .word     2218467,     -613238,    -2513018,     -141835
    .word   568482643,  -157142369,  -643961400,   -36345249
    .word     1310261,     1354892,       89301,    -2998219
    .word   335754661,   347191365,    22883400,  -768294260
    .word     3197248,    -1987814,     3488383,     4166425
    .word   819295484,  -509377762,   893898890,  1067647297
    .word     4018989,    -2071829,     -676590,           0
    .word  1029866791,  -530906624,  -173376332,           0
    .word       12417,    -2642980,     3838479,    -2296099
    .word     3181859,  -677264190,   983611064,  -588375860
    .word    -1254190,    -3195676,    -1239911,    -3747250
    .word  -321386456,  -818892658,  -317727459,  -960233614
    .word     3334383,    -2462444,     -169688,      565603
    .word   854436357,  -631001801,   -43482586,   144935890
    .word     3506380,    -1095468,      434125,           0
    .word   898510625,  -280713909,   111244624,           0
    .word     3180456,     3611750,     1727088,     1772588
    .word   814992530,   925511710,   442566669,   454226054
    .word      268456,    -2387513,    -2192938,     4146264
    .word    68791907,  -611800717,  -561940831,  1062481036
    .word     2962264,    -1148858,     -482649,    -1528066
    .word   759080783,  -294395108,  -123678909,  -391567239
    .word     -928749,     -394148,     3524442,           0
    .word  -237992130,  -101000509,   903139016,           0
    .word     2455377,     -635956,     3768948,     3410568
    .word   629190881,  -162963861,   965793731,   873958779
    .word      250446,     3551006,    -2678278,     1685153
    .word    64176841,   909946047,  -686309310,   431820817
    .word    -4158088,     1109516,     2983781,    -2811291
    .word -1065510939,   284313712,   764594519,  -720393920
    .word    -1159875,    -3704823,     1674615,           0
    .word  -297218217,  -949361686,   429120452,           0
    .word     3759465,    -1596822,     2454145,     -822541
    .word   963363710,  -409185979,   628875181,  -210776307
    .word     3956944,     1979497,    -1009365,       27812
    .word  1013967746,   507246529,  -258649997,     7126831
    .word     3815725,    -1937570,    -2028118,    -2508980
    .word   977780347,  -496502727,  -519705671,  -642926661
    .word    -2101410,     3110818,    -2663378,           0
    .word  -538486762,   797147778,  -682491182,           0
    .word     3716946,     2296397,     3965306,      -87208
    .word   952468207,   588452222,  1016110510,   -22347069
    .word     3284915,     3956745,     -636927,    -1182243
    .word   841760171,  1013916752,  -163212680,  -302950022
    .word      274060,     3121440,     3222807,    -4183372
    .word    70227934,   799869667,   825844983, -1071989969
    .word     3586446,    -2740543,     4063053,           0
    .word   919027554,  -702264730,  1041158200,           0
    .word    -2772600,     1780227,     1455890,     1935420
    .word  -710479343,   456183549,   373072124,   495951789
    .word       59148,    -2660408,     2659525,       -1753
    .word    15156688,  -681730119,   681503850,     -449207
    .word    -3852015,     2635473,    -1277625,    -3073009
    .word  -987079667,   675340520,  -327391679,  -787459213
    .word    -3182878,    -3602218,     3370349,           0
    .word  -815613168,  -923069133,   863652652,           0
.p2align 4
TURKEY_ASM_LOCAL(invntt_p2):
    .word     1221177,     -557458,     1005239,    -3764867
    .word   312926867,  -142848732,   257592709,  -964747974
    .word    -2129892,    -2682288,    -3542485,      601683
    .word  -545785280,  -687336873,  -907762539,   154181397
    .word     3201430,     3145678,     2883726,     3201494
    .word   820367122,   806080660,   738955404,   820383522
    .word    -3761513,    -3765607,       16382,     -294725
    .word  -963888510,  -964937599,     4197891,   -75523344
.p2align 4
TURKEY_ASM_LOCAL(shuf_s32_to_u8):
    .byte 0x00, 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x1c
    .byte 0x20, 0x24, 0x28, 0x2c, 0x30, 0x34, 0x38, 0x3c
.p2align 4
TURKEY_ASM_LOCAL(shuf_z17_main):
    .byte 0x00, 0x01, 0x02, 0xff, 0x02, 0x03, 0x04, 0xff
    .byte 0x04, 0x05, 0x06, 0xff, 0x06, 0x07, 0x08, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_z17_tail):
    .byte 0x07, 0x08, 0x09, 0xff, 0x09, 0x0a, 0x0b, 0xff
    .byte 0x0b, 0x0c, 0x0d, 0xff, 0x0d, 0x0e, 0x0f, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_z19_main):
    .byte 0x00, 0x01, 0x02, 0xff, 0x02, 0x03, 0x04, 0xff
    .byte 0x05, 0x06, 0x07, 0xff, 0x07, 0x08, 0x09, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_z19_tail):
    .byte 0x06, 0x07, 0x08, 0xff, 0x08, 0x09, 0x0a, 0xff
    .byte 0x0b, 0x0c, 0x0d, 0xff, 0x0d, 0x0e, 0x0f, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_t1_unp_lo):
    .byte 0x00, 0x01, 0xff, 0xff, 0x01, 0x02, 0xff, 0xff
    .byte 0x02, 0x03, 0xff, 0xff, 0x03, 0x04, 0xff, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_t1_unp_hi):
    .byte 0x05, 0x06, 0xff, 0xff, 0x06, 0x07, 0xff, 0xff
    .byte 0x07, 0x08, 0xff, 0xff, 0x08, 0x09, 0xff, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_t1_unp_tlo):
    .byte 0x06, 0x07, 0xff, 0xff, 0x07, 0x08, 0xff, 0xff
    .byte 0x08, 0x09, 0xff, 0xff, 0x09, 0x0a, 0xff, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_t1_unp_thi):
    .byte 0x0b, 0x0c, 0xff, 0xff, 0x0c, 0x0d, 0xff, 0xff
    .byte 0x0d, 0x0e, 0xff, 0xff, 0x0e, 0x0f, 0xff, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_t0_unp_lo):
    .byte 0x00, 0x01, 0x02, 0xff, 0x01, 0x02, 0x03, 0xff
    .byte 0x03, 0x04, 0x05, 0xff, 0x04, 0x05, 0x06, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_t0_unp_hi):
    .byte 0x06, 0x07, 0x08, 0xff, 0x08, 0x09, 0x0a, 0xff
    .byte 0x09, 0x0a, 0x0b, 0xff, 0x0b, 0x0c, 0xff, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_t0_unp_tlo):
    .byte 0x03, 0x04, 0x05, 0xff, 0x04, 0x05, 0x06, 0xff
    .byte 0x06, 0x07, 0x08, 0xff, 0x07, 0x08, 0x09, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_t0_unp_thi):
    .byte 0x09, 0x0a, 0x0b, 0xff, 0x0b, 0x0c, 0x0d, 0xff
    .byte 0x0c, 0x0d, 0x0e, 0xff, 0x0e, 0x0f, 0xff, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_p40_0):
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x09, 0x0a
    .byte 0x0b, 0x0c, 0x10, 0x11, 0x12, 0x13, 0x14, 0x18
.p2align 4
TURKEY_ASM_LOCAL(shuf_p40_2):
    .byte 0x04, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x10, 0x11
    .byte 0x12, 0x13, 0x14, 0x18, 0x19, 0x1a, 0x1b, 0x1c
.p2align 4
TURKEY_ASM_LOCAL(shuf_z17p_0):
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    .byte 0x10, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e
.p2align 4
TURKEY_ASM_LOCAL(shuf_z17p_1):
    .byte 0x0f, 0x18, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25
    .byte 0x26, 0x27, 0x30, 0x28, 0x29, 0x2a, 0x2b, 0x2c
.p2align 4
TURKEY_ASM_LOCAL(shuf_z17p_2):
    .byte 0x0d, 0x0e, 0x0f, 0x18, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shuf_t0p_0):
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    .byte 0x10, 0x11, 0x12, 0x13, 0x14, 0x08, 0x09, 0x0a
.p2align 4
TURKEY_ASM_LOCAL(shuf_t0p_1):
    .byte 0x12, 0x13, 0x14, 0x08, 0x09, 0x0a, 0x0b, 0x0c
    .byte 0x0d, 0x0e, 0x0f, 0x18, 0x19, 0x1a, 0x1b, 0x1c
.p2align 4
TURKEY_ASM_LOCAL(shuf_rej_u):
    .byte 0x00, 0x01, 0x02, 0xff, 0x03, 0x04, 0x05, 0xff
    .byte 0x06, 0x07, 0x08, 0xff, 0x09, 0x0a, 0x0b, 0xff
.p2align 4
TURKEY_ASM_LOCAL(shr_0246):
    .word           0,          -2,          -4,          -6
.p2align 4
TURKEY_ASM_LOCAL(shr_0404):
    .word           0,          -4,           0,          -4
.p2align 4
TURKEY_ASM_LOCAL(shr_t0_lo):
    .word           0,          -5,          -2,          -7
.p2align 4
TURKEY_ASM_LOCAL(shr_t0_hi):
    .word          -4,          -1,          -6,          -3
.p2align 4
TURKEY_ASM_LOCAL(rej_eta_tbl):
    .byte 0xff, 0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xff
    .byte 0x01, 0xff, 0xff, 0xff, 0x00, 0x01, 0xff, 0xff
    .byte 0x02, 0xff, 0xff, 0xff, 0x00, 0x02, 0xff, 0xff
    .byte 0x01, 0x02, 0xff, 0xff, 0x00, 0x01, 0x02, 0xff
    .byte 0x03, 0xff, 0xff, 0xff, 0x00, 0x03, 0xff, 0xff
    .byte 0x01, 0x03, 0xff, 0xff, 0x00, 0x01, 0x03, 0xff
    .byte 0x02, 0x03, 0xff, 0xff, 0x00, 0x02, 0x03, 0xff
    .byte 0x01, 0x02, 0x03, 0xff, 0x00, 0x01, 0x02, 0x03
TURKEY_ASM_LOCAL(rej_eta_consts):
    .byte 0x01, 0x02, 0x04, 0x08, 0x01, 0x02, 0x04, 0x08
    .byte 0x01, 0x02, 0x04, 0x08, 0x01, 0x02, 0x04, 0x08
    .byte 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01
    .byte 0x02, 0x02, 0x02, 0x02, 0x03, 0x03, 0x03, 0x03
    .byte 0x04, 0x04, 0x04, 0x04, 0x05, 0x05, 0x05, 0x05
    .byte 0x06, 0x06, 0x06, 0x06, 0x07, 0x07, 0x07, 0x07
    .byte 0x00, 0x01, 0x02, 0x03, 0x00, 0x01, 0x02, 0x03
    .byte 0x00, 0x01, 0x02, 0x03, 0x00, 0x01, 0x02, 0x03
    .byte 0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x04, 0x04
    .byte 0x08, 0x08, 0x08, 0x08, 0x0c, 0x0c, 0x0c, 0x0c
    .byte 0x02, 0x01, 0x00, 0xff, 0xfe, 0x02, 0x01, 0x00
    .byte 0xff, 0xfe, 0x02, 0x01, 0x00, 0xff, 0xfe, 0x00
.macro LOAD_VQ vreg, wtmp
    mov      \wtmp, #0xE001
    movk     \wtmp, #0x007F, lsl #16
    dup      \vreg\().4s, \wtmp
.endm

/* -MLDSA_Q = -8380417 = 0xFF801FFF fits a single ARM64 bitmask immediate. */
.macro LOAD_VNEGQ vreg, wtmp
    mov      \wtmp, #-8380417
    dup      \vreg\().4s, \wtmp
.endm

.macro LOAD_VQINV vreg, wtmp
    mov      \wtmp, #0x2001
    movk     \wtmp, #0x0380, lsl #16
    dup      \vreg\().4s, \wtmp
.endm

.macro DOT_INIT16 aptr, bptr
    ldp      q0, q1, [\aptr], #64
    ldp      q4, q5, [\bptr], #64
    ldp      q2, q3, [\aptr, #-32]
    ldp      q6, q7, [\bptr, #-32]
    smull    v16.2d, v0.2s, v4.2s
    smull2   v17.2d, v0.4s, v4.4s
    smull    v18.2d, v1.2s, v5.2s
    smull2   v19.2d, v1.4s, v5.4s
    smull    v20.2d, v2.2s, v6.2s
    smull2   v21.2d, v2.4s, v6.4s
    smull    v22.2d, v3.2s, v7.2s
    smull2   v23.2d, v3.4s, v7.4s
.endm

.macro DOT_ACC16 aptr, bptr
    ldp      q0, q1, [\aptr], #64
    ldp      q4, q5, [\bptr], #64
    ldp      q2, q3, [\aptr, #-32]
    ldp      q6, q7, [\bptr, #-32]
    smlal    v16.2d, v0.2s, v4.2s
    smlal2   v17.2d, v0.4s, v4.4s
    smlal    v18.2d, v1.2s, v5.2s
    smlal2   v19.2d, v1.4s, v5.4s
    smlal    v20.2d, v2.2s, v6.2s
    smlal2   v21.2d, v2.4s, v6.4s
    smlal    v22.2d, v3.2s, v7.2s
    smlal2   v23.2d, v3.4s, v7.4s
.endm

.macro DOT_SUB16 aptr, bptr
    ldp      q0, q1, [\aptr], #64
    ldp      q4, q5, [\bptr], #64
    ldp      q2, q3, [\aptr, #-32]
    ldp      q6, q7, [\bptr, #-32]
    smlsl    v16.2d, v0.2s, v4.2s
    smlsl2   v17.2d, v0.4s, v4.4s
    smlsl    v18.2d, v1.2s, v5.2s
    smlsl2   v19.2d, v1.4s, v5.4s
    smlsl    v20.2d, v2.2s, v6.2s
    smlsl2   v21.2d, v2.4s, v6.4s
    smlsl    v22.2d, v3.2s, v7.2s
    smlsl2   v23.2d, v3.4s, v7.4s
.endm

.macro DOT_REDUCE_STORE16 outptr
    uzp1     v0.4s, v16.4s, v17.4s
    uzp1     v1.4s, v18.4s, v19.4s
    mul      v0.4s, v0.4s, v31.4s
    uzp1     v2.4s, v20.4s, v21.4s
    mul      v1.4s, v1.4s, v31.4s
    uzp1     v3.4s, v22.4s, v23.4s
    mul      v2.4s, v2.4s, v31.4s
    mul      v3.4s, v3.4s, v31.4s
    smlsl    v16.2d, v0.2s, v30.2s
    smlsl2   v17.2d, v0.4s, v30.4s
    smlsl    v18.2d, v1.2s, v30.2s
    smlsl2   v19.2d, v1.4s, v30.4s
    smlsl    v20.2d, v2.2s, v30.2s
    smlsl2   v21.2d, v2.4s, v30.4s
    smlsl    v22.2d, v3.2s, v30.2s
    smlsl2   v23.2d, v3.4s, v30.4s
    uzp2     v0.4s, v16.4s, v17.4s
    uzp2     v1.4s, v18.4s, v19.4s
    uzp2     v2.4s, v20.4s, v21.4s
    uzp2     v3.4s, v22.4s, v23.4s
    stp      q0, q1, [\outptr], #64
    stp      q2, q3, [\outptr, #-32]
.endm
/*
 * void turkey_mldsa_ntt_neon(int32_t r[256])
 * Barrett multiplication (mul + sqrdmulh + mla by -Q). Saves only the caller's d8..d11.
 */
TURKEY_ASM_FUNC turkey_mldsa_ntt_neon
    stp      d8,  d9,  [sp, #-32]!
    stp      d10, d11, [sp, #16]

    LOAD_VNEGQ v31, w8
    TURKEY_ASM_ADR_LOCAL x3, TURKEY_ASM_LOCAL(ntt_p1)
    mov      x1, x0
    mov      x4, #4

.Lntt_p1_loop:
    ldp      q24, q25, [x3, #0]
    ldr      q16, [x1, #512]
    ldr      q20, [x1, #768]
    ldr      q18, [x1, #640]
    ldr      q22, [x1, #896]
    ldr      q0,  [x1, #0]
    ldr      q4,  [x1, #256]
    mul      v8.4s, v16.4s, v24.s[1]
    sqrdmulh v26.4s, v16.4s, v25.s[1]
    ldr      q2,  [x1, #128]
    ldr      q6,  [x1, #384]
    mul      v9.4s, v20.4s, v24.s[1]
    sqrdmulh v27.4s, v20.4s, v25.s[1]
    ldr      q17, [x1, #576]
    ldr      q21, [x1, #832]
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v18.4s, v24.s[1]
    sqrdmulh v28.4s, v18.4s, v25.s[1]
    ldr      q19, [x1, #704]
    ldr      q23, [x1, #960]
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v22.4s, v24.s[1]
    sqrdmulh v29.4s, v22.4s, v25.s[1]
    sub      v16.4s, v0.4s, v8.4s
    add      v0.4s, v0.4s, v8.4s
    ldr      q1,  [x1, #64]
    ldr      q5,  [x1, #320]
    mla      v10.4s, v28.4s, v31.4s
    mul      v8.4s, v17.4s, v24.s[1]
    sqrdmulh v26.4s, v17.4s, v25.s[1]
    sub      v20.4s, v4.4s, v9.4s
    add      v4.4s, v4.4s, v9.4s
    ldr      q3,  [x1, #192]
    ldr      q7,  [x1, #448]
    mla      v11.4s, v29.4s, v31.4s
    mul      v9.4s, v21.4s, v24.s[1]
    sqrdmulh v27.4s, v21.4s, v25.s[1]
    sub      v18.4s, v2.4s, v10.4s
    add      v2.4s, v2.4s, v10.4s
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v19.4s, v24.s[1]
    sqrdmulh v28.4s, v19.4s, v25.s[1]
    sub      v22.4s, v6.4s, v11.4s
    add      v6.4s, v6.4s, v11.4s
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v23.4s, v24.s[1]
    sqrdmulh v29.4s, v23.4s, v25.s[1]
    sub      v17.4s, v1.4s, v8.4s
    add      v1.4s, v1.4s, v8.4s
    mla      v10.4s, v28.4s, v31.4s
    mul      v8.4s, v4.4s, v24.s[2]
    sqrdmulh v26.4s, v4.4s, v25.s[2]
    sub      v21.4s, v5.4s, v9.4s
    add      v5.4s, v5.4s, v9.4s
    mla      v11.4s, v29.4s, v31.4s
    mul      v9.4s, v6.4s, v24.s[2]
    sqrdmulh v27.4s, v6.4s, v25.s[2]
    sub      v19.4s, v3.4s, v10.4s
    add      v3.4s, v3.4s, v10.4s
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v5.4s, v24.s[2]
    sqrdmulh v28.4s, v5.4s, v25.s[2]
    sub      v23.4s, v7.4s, v11.4s
    add      v7.4s, v7.4s, v11.4s
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v20.4s, v24.s[3]
    sqrdmulh v29.4s, v20.4s, v25.s[3]
    sub      v4.4s, v0.4s, v8.4s
    add      v0.4s, v0.4s, v8.4s
    mla      v10.4s, v28.4s, v31.4s
    mul      v8.4s, v7.4s, v24.s[2]
    sqrdmulh v26.4s, v7.4s, v25.s[2]
    sub      v6.4s, v2.4s, v9.4s
    add      v2.4s, v2.4s, v9.4s
    mla      v11.4s, v29.4s, v31.4s
    mul      v9.4s, v22.4s, v24.s[3]
    sqrdmulh v27.4s, v22.4s, v25.s[3]
    sub      v5.4s, v1.4s, v10.4s
    add      v1.4s, v1.4s, v10.4s
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v21.4s, v24.s[3]
    sqrdmulh v28.4s, v21.4s, v25.s[3]
    sub      v20.4s, v16.4s, v11.4s
    add      v16.4s, v16.4s, v11.4s
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v23.4s, v24.s[3]
    sqrdmulh v29.4s, v23.4s, v25.s[3]
    sub      v7.4s, v3.4s, v8.4s
    add      v3.4s, v3.4s, v8.4s
    ldp      q24, q25, [x3, #32]
    mla      v10.4s, v28.4s, v31.4s
    mul      v8.4s, v2.4s, v24.s[0]
    sqrdmulh v26.4s, v2.4s, v25.s[0]
    sub      v22.4s, v18.4s, v9.4s
    add      v18.4s, v18.4s, v9.4s
    mla      v11.4s, v29.4s, v31.4s
    mul      v9.4s, v3.4s, v24.s[0]
    sqrdmulh v27.4s, v3.4s, v25.s[0]
    sub      v21.4s, v17.4s, v10.4s
    add      v17.4s, v17.4s, v10.4s
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v6.4s, v24.s[1]
    sqrdmulh v28.4s, v6.4s, v25.s[1]
    sub      v23.4s, v19.4s, v11.4s
    add      v19.4s, v19.4s, v11.4s
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v7.4s, v24.s[1]
    sqrdmulh v29.4s, v7.4s, v25.s[1]
    sub      v2.4s, v0.4s, v8.4s
    add      v0.4s, v0.4s, v8.4s
    mla      v10.4s, v28.4s, v31.4s
    mul      v8.4s, v18.4s, v24.s[2]
    sqrdmulh v26.4s, v18.4s, v25.s[2]
    sub      v3.4s, v1.4s, v9.4s
    add      v1.4s, v1.4s, v9.4s
    mla      v11.4s, v29.4s, v31.4s
    mul      v9.4s, v19.4s, v24.s[2]
    sqrdmulh v27.4s, v19.4s, v25.s[2]
    sub      v6.4s, v4.4s, v10.4s
    add      v4.4s, v4.4s, v10.4s
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v22.4s, v24.s[3]
    sqrdmulh v28.4s, v22.4s, v25.s[3]
    sub      v7.4s, v5.4s, v11.4s
    add      v5.4s, v5.4s, v11.4s
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v23.4s, v24.s[3]
    sqrdmulh v29.4s, v23.4s, v25.s[3]
    sub      v18.4s, v16.4s, v8.4s
    add      v16.4s, v16.4s, v8.4s
    ldp      q24, q25, [x3, #64]
    mla      v10.4s, v28.4s, v31.4s
    mul      v8.4s, v1.4s, v24.s[0]
    sqrdmulh v26.4s, v1.4s, v25.s[0]
    sub      v19.4s, v17.4s, v9.4s
    add      v17.4s, v17.4s, v9.4s
    mla      v11.4s, v29.4s, v31.4s
    mul      v9.4s, v3.4s, v24.s[1]
    sqrdmulh v27.4s, v3.4s, v25.s[1]
    sub      v22.4s, v20.4s, v10.4s
    add      v20.4s, v20.4s, v10.4s
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v5.4s, v24.s[2]
    sqrdmulh v28.4s, v5.4s, v25.s[2]
    sub      v23.4s, v21.4s, v11.4s
    add      v21.4s, v21.4s, v11.4s
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v7.4s, v24.s[3]
    sqrdmulh v29.4s, v7.4s, v25.s[3]
    sub      v1.4s, v0.4s, v8.4s
    add      v0.4s, v0.4s, v8.4s
    ldp      q24, q25, [x3, #96]
    mla      v10.4s, v28.4s, v31.4s
    mul      v8.4s, v17.4s, v24.s[0]
    sqrdmulh v26.4s, v17.4s, v25.s[0]
    sub      v3.4s, v2.4s, v9.4s
    add      v2.4s, v2.4s, v9.4s
    str      q0,  [x1, #0]
    str      q1,  [x1, #64]
    mla      v11.4s, v29.4s, v31.4s
    mul      v9.4s, v19.4s, v24.s[1]
    sqrdmulh v27.4s, v19.4s, v25.s[1]
    sub      v5.4s, v4.4s, v10.4s
    add      v4.4s, v4.4s, v10.4s
    str      q2,  [x1, #128]
    str      q3,  [x1, #192]
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v21.4s, v24.s[2]
    sqrdmulh v28.4s, v21.4s, v25.s[2]
    sub      v7.4s, v6.4s, v11.4s
    add      v6.4s, v6.4s, v11.4s
    str      q4,  [x1, #256]
    str      q5,  [x1, #320]
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v23.4s, v24.s[3]
    sqrdmulh v29.4s, v23.4s, v25.s[3]
    sub      v17.4s, v16.4s, v8.4s
    add      v16.4s, v16.4s, v8.4s
    str      q6,  [x1, #384]
    str      q7,  [x1, #448]
    mla      v10.4s, v28.4s, v31.4s
    sub      v19.4s, v18.4s, v9.4s
    add      v18.4s, v18.4s, v9.4s
    str      q16, [x1, #512]
    str      q17, [x1, #576]
    mla      v11.4s, v29.4s, v31.4s
    sub      v21.4s, v20.4s, v10.4s
    add      v20.4s, v20.4s, v10.4s
    str      q18, [x1, #640]
    str      q19, [x1, #704]
    sub      v23.4s, v22.4s, v11.4s
    add      v22.4s, v22.4s, v11.4s
    str      q20, [x1, #768]
    str      q21, [x1, #832]
    str      q22, [x1, #896]
    str      q23, [x1, #960]
    add      x1, x1, #16
    subs     x4, x4, #1
    b.ne     .Lntt_p1_loop

    /* Pass 2: len=8, 4, 2, 1 on 32 coefficients per iteration */
    TURKEY_ASM_ADR_LOCAL x3, TURKEY_ASM_LOCAL(ntt_p2)
    mov      x1, x0
    mov      x4, #8

.Lntt_p2_loop:
    ldp      q0, q1, [x1, #0]
    ldp      q2, q3, [x1, #32]
    ldp      q4, q5, [x1, #64]
    ldp      q6, q7, [x1, #96]
    ldp      q16, q17, [x3, #0]
    ldp      q18, q19, [x3, #128]
    mul      v8.4s, v3.4s, v16.s[0]
    sqrdmulh v26.4s, v3.4s, v17.s[0]
    mul      v9.4s, v7.4s, v18.s[0]
    sqrdmulh v27.4s, v7.4s, v19.s[0]
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v2.4s, v16.s[0]
    sqrdmulh v28.4s, v2.4s, v17.s[0]
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v6.4s, v18.s[0]
    sqrdmulh v29.4s, v6.4s, v19.s[0]
    sub      v3.4s, v1.4s, v8.4s
    add      v1.4s, v1.4s, v8.4s
    ldp      q20, q21, [x3, #32]
    mla      v10.4s, v28.4s, v31.4s
    mul      v8.4s, v1.4s, v16.s[1]
    sqrdmulh v26.4s, v1.4s, v17.s[1]
    sub      v7.4s, v5.4s, v9.4s
    add      v5.4s, v5.4s, v9.4s
    mla      v11.4s, v29.4s, v31.4s
    mul      v9.4s, v3.4s, v16.s[2]
    sqrdmulh v27.4s, v3.4s, v17.s[2]
    sub      v2.4s, v0.4s, v10.4s
    add      v0.4s, v0.4s, v10.4s
    ldp      q22, q23, [x3, #160]
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v5.4s, v18.s[1]
    sqrdmulh v28.4s, v5.4s, v19.s[1]
    sub      v6.4s, v4.4s, v11.4s
    add      v4.4s, v4.4s, v11.4s
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v7.4s, v18.s[2]
    sqrdmulh v29.4s, v7.4s, v19.s[2]
    sub      v1.4s, v0.4s, v8.4s
    add      v0.4s, v0.4s, v8.4s
    mla      v10.4s, v28.4s, v31.4s
    sub      v3.4s, v2.4s, v9.4s
    add      v2.4s, v2.4s, v9.4s
    trn1     v16.4s, v0.4s, v1.4s
    trn2     v17.4s, v0.4s, v1.4s
    trn1     v24.4s, v2.4s, v3.4s
    trn2     v25.4s, v2.4s, v3.4s
    trn1     v0.2d,  v16.2d, v24.2d
    trn1     v1.2d,  v17.2d, v25.2d
    trn2     v2.2d,  v16.2d, v24.2d
    trn2     v3.2d,  v17.2d, v25.2d
    mla      v11.4s, v29.4s, v31.4s
    mul      v8.4s, v3.4s, v20.4s
    sqrdmulh v26.4s, v3.4s, v21.4s
    sub      v5.4s, v4.4s, v10.4s
    add      v4.4s, v4.4s, v10.4s
    mul      v9.4s, v2.4s, v20.4s
    sqrdmulh v27.4s, v2.4s, v21.4s
    sub      v7.4s, v6.4s, v11.4s
    add      v6.4s, v6.4s, v11.4s
    trn1     v16.4s, v4.4s, v5.4s
    trn2     v17.4s, v4.4s, v5.4s
    trn1     v24.4s, v6.4s, v7.4s
    trn2     v25.4s, v6.4s, v7.4s
    trn1     v4.2d,  v16.2d, v24.2d
    trn1     v5.2d,  v17.2d, v25.2d
    trn2     v6.2d,  v16.2d, v24.2d
    trn2     v7.2d,  v17.2d, v25.2d
    ldp      q16, q17, [x3, #64]
    ldp      q18, q19, [x3, #96]
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v7.4s, v22.4s
    sqrdmulh v28.4s, v7.4s, v23.4s
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v6.4s, v22.4s
    sqrdmulh v29.4s, v6.4s, v23.4s
    sub      v3.4s, v1.4s, v8.4s
    add      v1.4s, v1.4s, v8.4s
    ldp      q20, q21, [x3, #192]
    ldp      q22, q23, [x3, #224]
    mla      v10.4s, v28.4s, v31.4s
    mul      v8.4s, v1.4s, v16.4s
    sqrdmulh v26.4s, v1.4s, v17.4s
    sub      v2.4s, v0.4s, v9.4s
    add      v0.4s, v0.4s, v9.4s
    mla      v11.4s, v29.4s, v31.4s
    mul      v9.4s, v3.4s, v18.4s
    sqrdmulh v27.4s, v3.4s, v19.4s
    sub      v7.4s, v5.4s, v10.4s
    add      v5.4s, v5.4s, v10.4s
    mla      v8.4s, v26.4s, v31.4s
    mul      v10.4s, v5.4s, v20.4s
    sqrdmulh v28.4s, v5.4s, v21.4s
    sub      v6.4s, v4.4s, v11.4s
    add      v4.4s, v4.4s, v11.4s
    mla      v9.4s, v27.4s, v31.4s
    mul      v11.4s, v7.4s, v22.4s
    sqrdmulh v29.4s, v7.4s, v23.4s
    sub      v1.4s, v0.4s, v8.4s
    add      v0.4s, v0.4s, v8.4s
    mla      v10.4s, v28.4s, v31.4s
    sub      v3.4s, v2.4s, v9.4s
    add      v2.4s, v2.4s, v9.4s
    mla      v11.4s, v29.4s, v31.4s
    sub      v5.4s, v4.4s, v10.4s
    add      v4.4s, v4.4s, v10.4s
    st4      {v0.4s, v1.4s, v2.4s, v3.4s}, [x1], #64
    sub      v7.4s, v6.4s, v11.4s
    add      v6.4s, v6.4s, v11.4s
    add      x3, x3, #256
    st4      {v4.4s, v5.4s, v6.4s, v7.4s}, [x1], #64
    subs     x4, x4, #1
    b.ne     .Lntt_p2_loop

    ldp      d10, d11, [sp, #16]
    ldp      d8,  d9,  [sp], #32
    ret
TURKEY_ASM_END turkey_mldsa_ntt_neon
/*
 * void turkey_mldsa_invntt_neon(int32_t r[256])
 * Barrett multiplication (mul + sqrdmulh + mla by -Q). Saves only the caller's d8..d11.
 */
TURKEY_ASM_FUNC turkey_mldsa_invntt_neon
    stp      d8,  d9,  [sp, #-32]!
    stp      d10, d11, [sp, #16]

    LOAD_VNEGQ v31, w8
    TURKEY_ASM_ADR_LOCAL x3, TURKEY_ASM_LOCAL(invntt_p1)
    mov      x1, x0
    mov      x4, #8

.Linv_p1_loop:
    mov      x2, x1
    ld4      {v0.4s, v1.4s, v2.4s, v3.4s}, [x1], #64
    ld4      {v4.4s, v5.4s, v6.4s, v7.4s}, [x1], #64
    ldp      q16, q17, [x3, #0]
    ldp      q18, q19, [x3, #32]
    ldp      q20, q21, [x3, #128]
    ldp      q22, q23, [x3, #160]
    sub      v8.4s, v0.4s, v1.4s
    add      v0.4s, v0.4s, v1.4s
    sub      v9.4s, v2.4s, v3.4s
    add      v2.4s, v2.4s, v3.4s
    mul      v1.4s, v8.4s, v16.4s
    sqrdmulh v26.4s, v8.4s, v17.4s
    sub      v10.4s, v4.4s, v5.4s
    add      v4.4s, v4.4s, v5.4s
    mul      v3.4s, v9.4s, v18.4s
    sqrdmulh v27.4s, v9.4s, v19.4s
    ldp      q24, q25, [x3, #64]
    sub      v11.4s, v6.4s, v7.4s
    add      v6.4s, v6.4s, v7.4s
    mla      v1.4s, v26.4s, v31.4s
    mul      v5.4s, v10.4s, v20.4s
    sqrdmulh v28.4s, v10.4s, v21.4s
    sub      v8.4s, v0.4s, v2.4s
    add      v0.4s, v0.4s, v2.4s
    mla      v3.4s, v27.4s, v31.4s
    mul      v7.4s, v11.4s, v22.4s
    sqrdmulh v29.4s, v11.4s, v23.4s
    ldp      q16, q17, [x3, #192]
    sub      v9.4s, v1.4s, v3.4s
    add      v1.4s, v1.4s, v3.4s
    mla      v5.4s, v28.4s, v31.4s
    mul      v2.4s, v8.4s, v24.4s
    sqrdmulh v26.4s, v8.4s, v25.4s
    sub      v10.4s, v4.4s, v6.4s
    add      v4.4s, v4.4s, v6.4s
    mla      v7.4s, v29.4s, v31.4s
    mul      v3.4s, v9.4s, v24.4s
    sqrdmulh v27.4s, v9.4s, v25.4s
    sub      v11.4s, v5.4s, v7.4s
    add      v5.4s, v5.4s, v7.4s
    mla      v2.4s, v26.4s, v31.4s
    mul      v6.4s, v10.4s, v16.4s
    sqrdmulh v28.4s, v10.4s, v17.4s
    mla      v3.4s, v27.4s, v31.4s
    mul      v7.4s, v11.4s, v16.4s
    sqrdmulh v29.4s, v11.4s, v17.4s
    trn1     v18.4s, v0.4s, v1.4s
    trn2     v19.4s, v0.4s, v1.4s
    trn1     v20.4s, v2.4s, v3.4s
    trn2     v21.4s, v2.4s, v3.4s
    trn1     v0.2d,  v18.2d, v20.2d
    trn1     v1.2d,  v19.2d, v21.2d
    trn2     v2.2d,  v18.2d, v20.2d
    trn2     v3.2d,  v19.2d, v21.2d
    ldp      q22, q23, [x3, #96]
    sub      v8.4s, v0.4s, v1.4s
    add      v0.4s, v0.4s, v1.4s
    mla      v6.4s, v28.4s, v31.4s
    sub      v9.4s, v2.4s, v3.4s
    add      v2.4s, v2.4s, v3.4s
    mla      v7.4s, v29.4s, v31.4s
    mul      v1.4s, v8.4s, v22.s[0]
    sqrdmulh v26.4s, v8.4s, v23.s[0]
    trn1     v18.4s, v4.4s, v5.4s
    trn2     v19.4s, v4.4s, v5.4s
    trn1     v20.4s, v6.4s, v7.4s
    trn2     v21.4s, v6.4s, v7.4s
    trn1     v4.2d,  v18.2d, v20.2d
    trn1     v5.2d,  v19.2d, v21.2d
    trn2     v6.2d,  v18.2d, v20.2d
    trn2     v7.2d,  v19.2d, v21.2d
    ldp      q24, q25, [x3, #224]
    sub      v10.4s, v4.4s, v5.4s
    add      v4.4s, v4.4s, v5.4s
    mul      v3.4s, v9.4s, v22.s[1]
    sqrdmulh v27.4s, v9.4s, v23.s[1]
    sub      v11.4s, v6.4s, v7.4s
    add      v6.4s, v6.4s, v7.4s
    mla      v1.4s, v26.4s, v31.4s
    mul      v5.4s, v10.4s, v24.s[0]
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    sub      v8.4s, v0.4s, v2.4s
    add      v0.4s, v0.4s, v2.4s
    mla      v3.4s, v27.4s, v31.4s
    mul      v7.4s, v11.4s, v24.s[1]
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    sub      v9.4s, v1.4s, v3.4s
    add      v1.4s, v1.4s, v3.4s
    mla      v5.4s, v28.4s, v31.4s
    mul      v2.4s, v8.4s, v22.s[2]
    sqrdmulh v26.4s, v8.4s, v23.s[2]
    srshr    v16.4s, v0.4s, #23
    sub      v10.4s, v4.4s, v6.4s
    add      v4.4s, v4.4s, v6.4s
    mla      v7.4s, v29.4s, v31.4s
    mul      v3.4s, v9.4s, v22.s[2]
    sqrdmulh v27.4s, v9.4s, v23.s[2]
    sub      v11.4s, v5.4s, v7.4s
    add      v5.4s, v5.4s, v7.4s
    mla      v2.4s, v26.4s, v31.4s
    mul      v6.4s, v10.4s, v24.s[2]
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    mla      v0.4s, v16.4s, v31.4s
    srshr    v17.4s, v4.4s, #23
    mla      v3.4s, v27.4s, v31.4s
    mul      v7.4s, v11.4s, v24.s[2]
    sqrdmulh v29.4s, v11.4s, v25.s[2]
    mla      v6.4s, v28.4s, v31.4s
    mla      v4.4s, v17.4s, v31.4s
    stp      q0, q1, [x2, #0]
    stp      q2, q3, [x2, #32]
    mla      v7.4s, v29.4s, v31.4s
    stp      q4, q5, [x2, #64]
    add      x3, x3, #256
    stp      q6, q7, [x2, #96]
    subs     x4, x4, #1
    b.ne     .Linv_p1_loop

    /* Pass 2: len=16, 32, 64, 128 with F_std / MZ1F_std folded in */
    TURKEY_ASM_ADR_LOCAL x3, TURKEY_ASM_LOCAL(invntt_p2)
    mov      x1, x0
    mov      x4, #4

.Linv_p2_loop:
    ldp      q24, q25, [x3, #0]
    ldr      q0,  [x1, #0]
    ldr      q1,  [x1, #64]
    ldr      q2,  [x1, #128]
    ldr      q3,  [x1, #192]
    ldr      q4,  [x1, #256]
    ldr      q5,  [x1, #320]
    sub      v8.4s, v0.4s, v1.4s
    add      v0.4s, v0.4s, v1.4s
    ldr      q6,  [x1, #384]
    ldr      q7,  [x1, #448]
    sub      v9.4s, v2.4s, v3.4s
    add      v2.4s, v2.4s, v3.4s
    mul      v1.4s, v8.4s, v24.s[0]
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    ldr      q16, [x1, #512]
    ldr      q17, [x1, #576]
    sub      v10.4s, v4.4s, v5.4s
    add      v4.4s, v4.4s, v5.4s
    mul      v3.4s, v9.4s, v24.s[1]
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    ldr      q18, [x1, #640]
    ldr      q19, [x1, #704]
    sub      v11.4s, v6.4s, v7.4s
    add      v6.4s, v6.4s, v7.4s
    mla      v1.4s, v26.4s, v31.4s
    mul      v5.4s, v10.4s, v24.s[2]
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    ldr      q20, [x1, #768]
    ldr      q21, [x1, #832]
    sub      v8.4s, v16.4s, v17.4s
    add      v16.4s, v16.4s, v17.4s
    mla      v3.4s, v27.4s, v31.4s
    mul      v7.4s, v11.4s, v24.s[3]
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    ldr      q22, [x1, #896]
    ldr      q23, [x1, #960]
    ldp      q24, q25, [x3, #32]
    sub      v9.4s, v18.4s, v19.4s
    add      v18.4s, v18.4s, v19.4s
    mla      v5.4s, v28.4s, v31.4s
    mul      v17.4s, v8.4s, v24.s[0]
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    sub      v10.4s, v20.4s, v21.4s
    add      v20.4s, v20.4s, v21.4s
    mla      v7.4s, v29.4s, v31.4s
    mul      v19.4s, v9.4s, v24.s[1]
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    sub      v11.4s, v22.4s, v23.4s
    add      v22.4s, v22.4s, v23.4s
    mla      v17.4s, v26.4s, v31.4s
    mul      v21.4s, v10.4s, v24.s[2]
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    sub      v8.4s, v0.4s, v2.4s
    add      v0.4s, v0.4s, v2.4s
    mla      v19.4s, v27.4s, v31.4s
    mul      v23.4s, v11.4s, v24.s[3]
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    ldp      q24, q25, [x3, #64]
    sub      v9.4s, v1.4s, v3.4s
    add      v1.4s, v1.4s, v3.4s
    mla      v21.4s, v28.4s, v31.4s
    mul      v2.4s, v8.4s, v24.s[0]
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    sub      v10.4s, v4.4s, v6.4s
    add      v4.4s, v4.4s, v6.4s
    mla      v23.4s, v29.4s, v31.4s
    mul      v3.4s, v9.4s, v24.s[0]
    sqrdmulh v27.4s, v9.4s, v25.s[0]
    sub      v11.4s, v5.4s, v7.4s
    add      v5.4s, v5.4s, v7.4s
    mla      v2.4s, v26.4s, v31.4s
    mul      v6.4s, v10.4s, v24.s[1]
    sqrdmulh v28.4s, v10.4s, v25.s[1]
    sub      v8.4s, v16.4s, v18.4s
    add      v16.4s, v16.4s, v18.4s
    mla      v3.4s, v27.4s, v31.4s
    mul      v7.4s, v11.4s, v24.s[1]
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    sub      v9.4s, v17.4s, v19.4s
    add      v17.4s, v17.4s, v19.4s
    mla      v6.4s, v28.4s, v31.4s
    mul      v18.4s, v8.4s, v24.s[2]
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    sub      v10.4s, v20.4s, v22.4s
    add      v20.4s, v20.4s, v22.4s
    mla      v7.4s, v29.4s, v31.4s
    mul      v19.4s, v9.4s, v24.s[2]
    sqrdmulh v27.4s, v9.4s, v25.s[2]
    sub      v11.4s, v21.4s, v23.4s
    add      v21.4s, v21.4s, v23.4s
    mla      v18.4s, v26.4s, v31.4s
    mul      v22.4s, v10.4s, v24.s[3]
    sqrdmulh v28.4s, v10.4s, v25.s[3]
    sub      v8.4s, v0.4s, v4.4s
    add      v0.4s, v0.4s, v4.4s
    mla      v19.4s, v27.4s, v31.4s
    mul      v23.4s, v11.4s, v24.s[3]
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    ldp      q24, q25, [x3, #96]
    sub      v9.4s, v16.4s, v20.4s
    add      v16.4s, v16.4s, v20.4s
    mla      v22.4s, v28.4s, v31.4s
    mul      v4.4s, v8.4s, v24.s[0]
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    sub      v10.4s, v2.4s, v6.4s
    add      v2.4s, v2.4s, v6.4s
    mla      v23.4s, v29.4s, v31.4s
    mul      v20.4s, v9.4s, v24.s[1]
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    sub      v11.4s, v18.4s, v22.4s
    add      v18.4s, v18.4s, v22.4s
    mla      v4.4s, v26.4s, v31.4s
    mul      v6.4s, v10.4s, v24.s[0]
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    sub      v8.4s, v1.4s, v5.4s
    add      v1.4s, v1.4s, v5.4s
    mla      v20.4s, v27.4s, v31.4s
    mul      v22.4s, v11.4s, v24.s[1]
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    sub      v9.4s, v17.4s, v21.4s
    add      v17.4s, v17.4s, v21.4s
    mla      v6.4s, v28.4s, v31.4s
    mul      v5.4s, v8.4s, v24.s[0]
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    sub      v10.4s, v3.4s, v7.4s
    add      v3.4s, v3.4s, v7.4s
    mla      v22.4s, v29.4s, v31.4s
    mul      v21.4s, v9.4s, v24.s[1]
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    sub      v11.4s, v19.4s, v23.4s
    add      v19.4s, v19.4s, v23.4s
    mla      v5.4s, v26.4s, v31.4s
    mul      v7.4s, v10.4s, v24.s[0]
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    add      v8.4s, v0.4s, v16.4s
    mla      v21.4s, v27.4s, v31.4s
    mul      v23.4s, v11.4s, v24.s[1]
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    sub      v9.4s, v0.4s, v16.4s
    mla      v7.4s, v28.4s, v31.4s
    mul      v0.4s, v8.4s, v24.s[2]
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    add      v10.4s, v2.4s, v18.4s
    mla      v23.4s, v29.4s, v31.4s
    mul      v16.4s, v9.4s, v24.s[3]
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    sub      v11.4s, v2.4s, v18.4s
    mla      v0.4s, v26.4s, v31.4s
    mul      v2.4s, v10.4s, v24.s[2]
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    add      v8.4s, v4.4s, v20.4s
    mla      v16.4s, v27.4s, v31.4s
    mul      v18.4s, v11.4s, v24.s[3]
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    str      q0, [x1, #0]
    sub      v9.4s, v4.4s, v20.4s
    mla      v2.4s, v28.4s, v31.4s
    mul      v4.4s, v8.4s, v24.s[2]
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    str      q16, [x1, #512]
    add      v10.4s, v6.4s, v22.4s
    mla      v18.4s, v29.4s, v31.4s
    mul      v20.4s, v9.4s, v24.s[3]
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    str      q2, [x1, #128]
    sub      v11.4s, v6.4s, v22.4s
    mla      v4.4s, v26.4s, v31.4s
    mul      v6.4s, v10.4s, v24.s[2]
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    str      q18, [x1, #640]
    add      v8.4s, v1.4s, v17.4s
    mla      v20.4s, v27.4s, v31.4s
    mul      v22.4s, v11.4s, v24.s[3]
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    str      q4, [x1, #256]
    sub      v9.4s, v1.4s, v17.4s
    mla      v6.4s, v28.4s, v31.4s
    mul      v1.4s, v8.4s, v24.s[2]
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    str      q20, [x1, #768]
    add      v10.4s, v3.4s, v19.4s
    mla      v22.4s, v29.4s, v31.4s
    mul      v17.4s, v9.4s, v24.s[3]
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    str      q6, [x1, #384]
    sub      v11.4s, v3.4s, v19.4s
    mla      v1.4s, v26.4s, v31.4s
    mul      v3.4s, v10.4s, v24.s[2]
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    str      q22, [x1, #896]
    add      v8.4s, v5.4s, v21.4s
    mla      v17.4s, v27.4s, v31.4s
    mul      v19.4s, v11.4s, v24.s[3]
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    str      q1, [x1, #64]
    sub      v9.4s, v5.4s, v21.4s
    mla      v3.4s, v28.4s, v31.4s
    mul      v5.4s, v8.4s, v24.s[2]
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    str      q17, [x1, #576]
    add      v10.4s, v7.4s, v23.4s
    mla      v19.4s, v29.4s, v31.4s
    mul      v21.4s, v9.4s, v24.s[3]
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    str      q3, [x1, #192]
    sub      v11.4s, v7.4s, v23.4s
    mla      v5.4s, v26.4s, v31.4s
    mul      v7.4s, v10.4s, v24.s[2]
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    str      q19, [x1, #704]
    mla      v21.4s, v27.4s, v31.4s
    mul      v23.4s, v11.4s, v24.s[3]
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    str      q5, [x1, #320]
    mla      v7.4s, v28.4s, v31.4s
    str      q21, [x1, #832]
    mla      v23.4s, v29.4s, v31.4s
    str      q7, [x1, #448]
    str      q23, [x1, #960]
    add      x1, x1, #16
    subs     x4, x4, #1
    b.ne     .Linv_p2_loop

    ldp      d10, d11, [sp, #16]
    ldp      d8,  d9,  [sp], #32
    ret
TURKEY_ASM_END turkey_mldsa_invntt_neon
TURKEY_ASM_FUNC turkey_mldsa_pointwise_mont_neon
    LOAD_VQ    v30, w8
    LOAD_VQINV v31, w8
    mov      x3, #16

.Lpw_loop:
    ldp      q0, q1, [x1], #64
    ldp      q4, q5, [x2], #64
    ldp      q2, q3, [x1, #-32]
    ldp      q6, q7, [x2, #-32]

    mul      v16.4s, v0.4s, v4.4s
    sqdmulh  v20.4s, v0.4s, v4.4s
    mul      v17.4s, v1.4s, v5.4s
    sqdmulh  v21.4s, v1.4s, v5.4s
    mul      v18.4s, v2.4s, v6.4s
    sqdmulh  v22.4s, v2.4s, v6.4s
    mul      v19.4s, v3.4s, v7.4s
    sqdmulh  v23.4s, v3.4s, v7.4s

    mul      v16.4s, v16.4s, v31.4s
    mul      v17.4s, v17.4s, v31.4s
    mul      v18.4s, v18.4s, v31.4s
    mul      v19.4s, v19.4s, v31.4s

    sqdmulh  v16.4s, v16.4s, v30.4s
    sqdmulh  v17.4s, v17.4s, v30.4s
    sqdmulh  v18.4s, v18.4s, v30.4s
    sqdmulh  v19.4s, v19.4s, v30.4s

    shsub    v0.4s, v20.4s, v16.4s
    shsub    v1.4s, v21.4s, v17.4s
    shsub    v2.4s, v22.4s, v18.4s
    shsub    v3.4s, v23.4s, v19.4s

    stp      q0, q1, [x0], #64
    stp      q2, q3, [x0, #-32]
    subs     x3, x3, #1
    b.ne     .Lpw_loop
    ret
TURKEY_ASM_END turkey_mldsa_pointwise_mont_neon

TURKEY_ASM_FUNC turkey_mldsa_dot_neon
    LOAD_VQ    v30, w8
    LOAD_VQINV v31, w8
    cmp      w3, #4
    b.eq     .Ldot_l4
    cmp      w3, #5
    b.eq     .Ldot_l5
    cmp      w3, #7
    b.eq     .Ldot_l7

    mov      x8, #0
.Ldot_gen_i:
    add      x9,  x1, x8
    add      x10, x2, x8
    ldp      q0, q1, [x9, #0]
    ldp      q4, q5, [x10, #0]
    ldp      q2, q3, [x9, #32]
    ldp      q6, q7, [x10, #32]
    smull    v16.2d, v0.2s, v4.2s
    smull2   v17.2d, v0.4s, v4.4s
    smull    v18.2d, v1.2s, v5.2s
    smull2   v19.2d, v1.4s, v5.4s
    smull    v20.2d, v2.2s, v6.2s
    smull2   v21.2d, v2.4s, v6.4s
    smull    v22.2d, v3.2s, v7.2s
    smull2   v23.2d, v3.4s, v7.4s
    subs     w11, w3, #1
    b.eq     .Ldot_gen_done_j
.Ldot_gen_j:
    add      x9,  x9,  #1024
    add      x10, x10, #1024
    ldp      q0, q1, [x9, #0]
    ldp      q4, q5, [x10, #0]
    ldp      q2, q3, [x9, #32]
    ldp      q6, q7, [x10, #32]
    smlal    v16.2d, v0.2s, v4.2s
    smlal2   v17.2d, v0.4s, v4.4s
    smlal    v18.2d, v1.2s, v5.2s
    smlal2   v19.2d, v1.4s, v5.4s
    smlal    v20.2d, v2.2s, v6.2s
    smlal2   v21.2d, v2.4s, v6.4s
    smlal    v22.2d, v3.2s, v7.2s
    smlal2   v23.2d, v3.4s, v7.4s
    subs     w11, w11, #1
    b.ne     .Ldot_gen_j
.Ldot_gen_done_j:
    DOT_REDUCE_STORE16 x0
    add      x8, x8, #64
    cmp      x8, #1024
    b.ne     .Ldot_gen_i
    ret

.Ldot_l4:
    add      x4,  x1, #1024
    add      x5,  x1, #2048
    add      x6,  x1, #3072
    add      x8,  x2, #1024
    add      x9,  x2, #2048
    add      x10, x2, #3072
    mov      x3, #16
.Ldot_l4_loop:
    DOT_INIT16 x1, x2
    DOT_ACC16  x4, x8
    DOT_ACC16  x5, x9
    DOT_ACC16  x6, x10
    DOT_REDUCE_STORE16 x0
    subs     x3, x3, #1
    b.ne     .Ldot_l4_loop
    ret

.Ldot_l5:
    add      x4,  x1, #1024
    add      x5,  x1, #2048
    add      x6,  x1, #3072
    add      x7,  x1, #4096
    add      x8,  x2, #1024
    add      x9,  x2, #2048
    add      x10, x2, #3072
    add      x11, x2, #4096
    mov      x3, #16
.Ldot_l5_loop:
    DOT_INIT16 x1, x2
    DOT_ACC16  x4, x8
    DOT_ACC16  x5, x9
    DOT_ACC16  x6, x10
    DOT_ACC16  x7, x11
    DOT_REDUCE_STORE16 x0
    subs     x3, x3, #1
    b.ne     .Ldot_l5_loop
    ret

.Ldot_l7:
    add      x4,  x1, #1024
    add      x5,  x1, #2048
    add      x6,  x1, #3072
    add      x7,  x1, #4096
    add      x8,  x7, #1024
    add      x9,  x7, #2048
    add      x10, x2, #1024
    add      x11, x2, #2048
    add      x12, x2, #3072
    add      x13, x2, #4096
    add      x14, x13, #1024
    add      x15, x13, #2048
    mov      x3, #16
.Ldot_l7_loop:
    DOT_INIT16 x1, x2
    DOT_ACC16  x4, x10
    DOT_ACC16  x5, x11
    DOT_ACC16  x6, x12
    DOT_ACC16  x7, x13
    DOT_ACC16  x8, x14
    DOT_ACC16  x9, x15
    DOT_REDUCE_STORE16 x0
    subs     x3, x3, #1
    b.ne     .Ldot_l7_loop
    ret
TURKEY_ASM_END turkey_mldsa_dot_neon

TURKEY_ASM_FUNC turkey_mldsa_dot_sub_neon
    LOAD_VQ    v30, w8
    LOAD_VQINV v31, w8
    cmp      w3, #4
    b.eq     .Ldotsub_l4
    cmp      w3, #5
    b.eq     .Ldotsub_l5
    cmp      w3, #7
    b.eq     .Ldotsub_l7

    mov      x8, #0
.Ldotsub_gen_i:
    add      x9,  x1, x8
    add      x10, x2, x8
    ldp      q0, q1, [x9, #0]
    ldp      q4, q5, [x10, #0]
    ldp      q2, q3, [x9, #32]
    ldp      q6, q7, [x10, #32]
    smull    v16.2d, v0.2s, v4.2s
    smull2   v17.2d, v0.4s, v4.4s
    smull    v18.2d, v1.2s, v5.2s
    smull2   v19.2d, v1.4s, v5.4s
    smull    v20.2d, v2.2s, v6.2s
    smull2   v21.2d, v2.4s, v6.4s
    smull    v22.2d, v3.2s, v7.2s
    smull2   v23.2d, v3.4s, v7.4s
    subs     w11, w3, #1
    b.eq     .Ldotsub_gen_done_j
.Ldotsub_gen_j:
    add      x9,  x9,  #1024
    add      x10, x10, #1024
    ldp      q0, q1, [x9, #0]
    ldp      q4, q5, [x10, #0]
    ldp      q2, q3, [x9, #32]
    ldp      q6, q7, [x10, #32]
    smlal    v16.2d, v0.2s, v4.2s
    smlal2   v17.2d, v0.4s, v4.4s
    smlal    v18.2d, v1.2s, v5.2s
    smlal2   v19.2d, v1.4s, v5.4s
    smlal    v20.2d, v2.2s, v6.2s
    smlal2   v21.2d, v2.4s, v6.4s
    smlal    v22.2d, v3.2s, v7.2s
    smlal2   v23.2d, v3.4s, v7.4s
    subs     w11, w11, #1
    b.ne     .Ldotsub_gen_j
.Ldotsub_gen_done_j:
    DOT_SUB16 x4, x5
    DOT_REDUCE_STORE16 x0
    add      x8, x8, #64
    cmp      x8, #1024
    b.ne     .Ldotsub_gen_i
    ret

.Ldotsub_l4:
    add      x6,  x1, #1024
    add      x7,  x1, #2048
    add      x8,  x1, #3072
    add      x9,  x2, #1024
    add      x10, x2, #2048
    add      x11, x2, #3072
    mov      x3, #16
.Ldotsub_l4_loop:
    DOT_INIT16 x1, x2
    DOT_ACC16  x6, x9
    DOT_ACC16  x7, x10
    DOT_ACC16  x8, x11
    DOT_SUB16  x4, x5
    DOT_REDUCE_STORE16 x0
    subs     x3, x3, #1
    b.ne     .Ldotsub_l4_loop
    ret

.Ldotsub_l5:
    add      x6,  x1, #1024
    add      x7,  x1, #2048
    add      x8,  x1, #3072
    add      x9,  x1, #4096
    add      x10, x2, #1024
    add      x11, x2, #2048
    add      x12, x2, #3072
    add      x13, x2, #4096
    mov      x3, #16
.Ldotsub_l5_loop:
    DOT_INIT16 x1, x2
    DOT_ACC16  x6, x10
    DOT_ACC16  x7, x11
    DOT_ACC16  x8, x12
    DOT_ACC16  x9, x13
    DOT_SUB16  x4, x5
    DOT_REDUCE_STORE16 x0
    subs     x3, x3, #1
    b.ne     .Ldotsub_l5_loop
    ret

.Ldotsub_l7:
    add      x6,  x1, #1024
    add      x7,  x1, #2048
    add      x8,  x1, #3072
    add      x9,  x1, #4096
    add      x10, x9, #1024
    add      x11, x9, #2048
    add      x12, x2, #1024
    add      x13, x2, #2048
    add      x14, x2, #3072
    add      x15, x2, #4096
    add      x16, x15, #1024
    add      x17, x15, #2048
    mov      x3, #16
.Ldotsub_l7_loop:
    DOT_INIT16 x1, x2
    DOT_ACC16  x6, x12
    DOT_ACC16  x7, x13
    DOT_ACC16  x8, x14
    DOT_ACC16  x9, x15
    DOT_ACC16  x10, x16
    DOT_ACC16  x11, x17
    DOT_SUB16  x4, x5
    DOT_REDUCE_STORE16 x0
    subs     x3, x3, #1
    b.ne     .Ldotsub_l7_loop
    ret
TURKEY_ASM_END turkey_mldsa_dot_sub_neon

TURKEY_ASM_FUNC turkey_mldsa_poly_add_neon
    mov      x3, #16
.Lpadd_loop:
    ldp      q0, q1, [x1], #64
    ldp      q4, q5, [x2], #64
    ldp      q2, q3, [x1, #-32]
    ldp      q6, q7, [x2, #-32]
    add      v0.4s, v0.4s, v4.4s
    add      v1.4s, v1.4s, v5.4s
    add      v2.4s, v2.4s, v6.4s
    add      v3.4s, v3.4s, v7.4s
    stp      q0, q1, [x0], #64
    stp      q2, q3, [x0, #-32]
    subs     x3, x3, #1
    b.ne     .Lpadd_loop
    ret
TURKEY_ASM_END turkey_mldsa_poly_add_neon

TURKEY_ASM_FUNC turkey_mldsa_poly_sub_neon
    mov      x3, #16
.Lpsub_loop:
    ldp      q0, q1, [x1], #64
    ldp      q4, q5, [x2], #64
    ldp      q2, q3, [x1, #-32]
    ldp      q6, q7, [x2, #-32]
    sub      v0.4s, v0.4s, v4.4s
    sub      v1.4s, v1.4s, v5.4s
    sub      v2.4s, v2.4s, v6.4s
    sub      v3.4s, v3.4s, v7.4s
    stp      q0, q1, [x0], #64
    stp      q2, q3, [x0, #-32]
    subs     x3, x3, #1
    b.ne     .Lpsub_loop
    ret
TURKEY_ASM_END turkey_mldsa_poly_sub_neon

TURKEY_ASM_FUNC turkey_mldsa_poly_reduce_neon
    LOAD_VNEGQ v31, w8
    mov      x1, #8
.Lpred_loop:
    ldp      q0, q1, [x0, #0]
    ldp      q2, q3, [x0, #32]
    srshr    v16.4s, v0.4s, #23
    srshr    v17.4s, v1.4s, #23
    ldp      q4, q5, [x0, #64]
    ldp      q6, q7, [x0, #96]
    srshr    v18.4s, v2.4s, #23
    srshr    v19.4s, v3.4s, #23
    mla      v0.4s, v16.4s, v31.4s
    mla      v1.4s, v17.4s, v31.4s
    srshr    v20.4s, v4.4s, #23
    srshr    v21.4s, v5.4s, #23
    mla      v2.4s, v18.4s, v31.4s
    mla      v3.4s, v19.4s, v31.4s
    srshr    v22.4s, v6.4s, #23
    srshr    v23.4s, v7.4s, #23
    stp      q0, q1, [x0, #0]
    mla      v4.4s, v20.4s, v31.4s
    mla      v5.4s, v21.4s, v31.4s
    stp      q2, q3, [x0, #32]
    mla      v6.4s, v22.4s, v31.4s
    mla      v7.4s, v23.4s, v31.4s
    stp      q4, q5, [x0, #64]
    stp      q6, q7, [x0, #96]
    add      x0, x0, #128
    subs     x1, x1, #1
    b.ne     .Lpred_loop
    ret
TURKEY_ASM_END turkey_mldsa_poly_reduce_neon

/*
 * int turkey_mldsa_poly_chknorm_neon(const int32_t a[256], int32_t bound)
 * Constant time: takes the maximum of |a[i]| over all coefficients, then compares once.
 */
TURKEY_ASM_FUNC turkey_mldsa_poly_chknorm_neon
    cmp      w1, #0
    b.le     .Lchk_bad
    mov      w8, #0xFC00
    movk     w8, #0x000F, lsl #16
    cmp      w1, w8
    b.gt     .Lchk_bad

    ldp      q16, q17, [x0, #0]
    ldp      q18, q19, [x0, #32]
    ldp      q0,  q1,  [x0, #64]
    ldp      q2,  q3,  [x0, #96]
    abs      v16.4s, v16.4s
    abs      v17.4s, v17.4s
    abs      v18.4s, v18.4s
    abs      v19.4s, v19.4s
    ldp      q4, q5, [x0, #128]
    abs      v0.4s, v0.4s
    abs      v1.4s, v1.4s
    ldp      q6, q7, [x0, #160]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    umax     v16.4s, v16.4s, v0.4s
    umax     v17.4s, v17.4s, v1.4s
    umax     v18.4s, v18.4s, v2.4s
    umax     v19.4s, v19.4s, v3.4s
    ldp      q0, q1, [x0, #192]
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    ldp      q2, q3, [x0, #224]
    abs      v6.4s, v6.4s
    abs      v7.4s, v7.4s
    umax     v16.4s, v16.4s, v4.4s
    umax     v17.4s, v17.4s, v5.4s
    umax     v18.4s, v18.4s, v6.4s
    umax     v19.4s, v19.4s, v7.4s
    ldp      q4, q5, [x0, #256]
    abs      v0.4s, v0.4s
    abs      v1.4s, v1.4s
    ldp      q6, q7, [x0, #288]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    umax     v16.4s, v16.4s, v0.4s
    umax     v17.4s, v17.4s, v1.4s
    umax     v18.4s, v18.4s, v2.4s
    umax     v19.4s, v19.4s, v3.4s
    ldp      q0, q1, [x0, #320]
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    ldp      q2, q3, [x0, #352]
    abs      v6.4s, v6.4s
    abs      v7.4s, v7.4s
    umax     v16.4s, v16.4s, v4.4s
    umax     v17.4s, v17.4s, v5.4s
    umax     v18.4s, v18.4s, v6.4s
    umax     v19.4s, v19.4s, v7.4s
    ldp      q4, q5, [x0, #384]
    abs      v0.4s, v0.4s
    abs      v1.4s, v1.4s
    ldp      q6, q7, [x0, #416]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    umax     v16.4s, v16.4s, v0.4s
    umax     v17.4s, v17.4s, v1.4s
    umax     v18.4s, v18.4s, v2.4s
    umax     v19.4s, v19.4s, v3.4s
    ldp      q0, q1, [x0, #448]
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    ldp      q2, q3, [x0, #480]
    abs      v6.4s, v6.4s
    abs      v7.4s, v7.4s
    umax     v16.4s, v16.4s, v4.4s
    umax     v17.4s, v17.4s, v5.4s
    umax     v18.4s, v18.4s, v6.4s
    umax     v19.4s, v19.4s, v7.4s
    ldp      q4, q5, [x0, #512]
    abs      v0.4s, v0.4s
    abs      v1.4s, v1.4s
    ldp      q6, q7, [x0, #544]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    umax     v16.4s, v16.4s, v0.4s
    umax     v17.4s, v17.4s, v1.4s
    umax     v18.4s, v18.4s, v2.4s
    umax     v19.4s, v19.4s, v3.4s
    ldp      q0, q1, [x0, #576]
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    ldp      q2, q3, [x0, #608]
    abs      v6.4s, v6.4s
    abs      v7.4s, v7.4s
    umax     v16.4s, v16.4s, v4.4s
    umax     v17.4s, v17.4s, v5.4s
    umax     v18.4s, v18.4s, v6.4s
    umax     v19.4s, v19.4s, v7.4s
    ldp      q4, q5, [x0, #640]
    abs      v0.4s, v0.4s
    abs      v1.4s, v1.4s
    ldp      q6, q7, [x0, #672]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    umax     v16.4s, v16.4s, v0.4s
    umax     v17.4s, v17.4s, v1.4s
    umax     v18.4s, v18.4s, v2.4s
    umax     v19.4s, v19.4s, v3.4s
    ldp      q0, q1, [x0, #704]
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    ldp      q2, q3, [x0, #736]
    abs      v6.4s, v6.4s
    abs      v7.4s, v7.4s
    umax     v16.4s, v16.4s, v4.4s
    umax     v17.4s, v17.4s, v5.4s
    umax     v18.4s, v18.4s, v6.4s
    umax     v19.4s, v19.4s, v7.4s
    ldp      q4, q5, [x0, #768]
    abs      v0.4s, v0.4s
    abs      v1.4s, v1.4s
    ldp      q6, q7, [x0, #800]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    umax     v16.4s, v16.4s, v0.4s
    umax     v17.4s, v17.4s, v1.4s
    umax     v18.4s, v18.4s, v2.4s
    umax     v19.4s, v19.4s, v3.4s
    ldp      q0, q1, [x0, #832]
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    ldp      q2, q3, [x0, #864]
    abs      v6.4s, v6.4s
    abs      v7.4s, v7.4s
    umax     v16.4s, v16.4s, v4.4s
    umax     v17.4s, v17.4s, v5.4s
    umax     v18.4s, v18.4s, v6.4s
    umax     v19.4s, v19.4s, v7.4s
    ldp      q4, q5, [x0, #896]
    abs      v0.4s, v0.4s
    abs      v1.4s, v1.4s
    ldp      q6, q7, [x0, #928]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    umax     v16.4s, v16.4s, v0.4s
    umax     v17.4s, v17.4s, v1.4s
    umax     v18.4s, v18.4s, v2.4s
    umax     v19.4s, v19.4s, v3.4s
    ldp      q0, q1, [x0, #960]
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    ldp      q2, q3, [x0, #992]
    abs      v6.4s, v6.4s
    abs      v7.4s, v7.4s
    umax     v16.4s, v16.4s, v4.4s
    umax     v17.4s, v17.4s, v5.4s
    umax     v18.4s, v18.4s, v6.4s
    umax     v19.4s, v19.4s, v7.4s
    abs      v0.4s, v0.4s
    abs      v1.4s, v1.4s
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    umax     v16.4s, v16.4s, v0.4s
    umax     v17.4s, v17.4s, v1.4s
    umax     v18.4s, v18.4s, v2.4s
    umax     v19.4s, v19.4s, v3.4s
    umax     v16.4s, v16.4s, v17.4s
    umax     v18.4s, v18.4s, v19.4s
    umax     v16.4s, v16.4s, v18.4s
    umaxv    s16, v16.4s
    fmov     w8, s16
    cmp      w8, w1
    cset     w0, hs
    ret
.Lchk_bad:
    mov      w0, #1
    ret
TURKEY_ASM_END turkey_mldsa_poly_chknorm_neon
TURKEY_ASM_FUNC turkey_mldsa_sparse_cs_sub_check_neon
    mov      w8, w7
    mov      w7, w6
    mov      x9, x2
    mov      w10, w3
    mov      x2, x1
    mov      x1, x0
    mov      x3, x4
    mov      w4, w5
    mov      x5, x9
    mov      w6, w10
    b        .Lsparse_cs_core
TURKEY_ASM_END turkey_mldsa_sparse_cs_sub_check_neon

TURKEY_ASM_FUNC turkey_mldsa_sparse_cs_add_check_neon
    ldr      w8, [sp]
.Lsparse_cs_core:
    cmp      w7, #2
    mov      w9, #63
    mov      w10, #31
    csel     w7, w9, w10, ls
    add      x11, x2, #256

.Lsparse_chunk:
    movi     v16.16b, #0
    movi     v17.16b, #0
    movi     v18.16b, #0
    movi     v19.16b, #0
    movi     v20.16b, #0
    movi     v21.16b, #0
    movi     v22.16b, #0
    movi     v23.16b, #0
    movi     v24.16b, #0
    movi     v25.16b, #0
    movi     v26.16b, #0
    movi     v27.16b, #0
    movi     v28.16b, #0
    movi     v29.16b, #0
    movi     v30.16b, #0
    movi     v31.16b, #0

    cmp      w4, w7
    csel     w14, w4, w7, lo
    sub      w15, w7, w14
    cmp      w6, w15
    csel     w15, w6, w15, lo
    sub      w4, w4, w14
    sub      w6, w6, w15

    cbz      w14, .Lsparse_minus_entry
.Lsparse_plus_loop:
    ldrb     w12, [x3], #1
    sub      x13, x11, x12
    ldp      q0, q1, [x13, #0]
    ldp      q2, q3, [x13, #32]
    ldp      q4, q5, [x13, #64]
    ldp      q6, q7, [x13, #96]
    add      v16.16b, v16.16b, v0.16b
    add      v17.16b, v17.16b, v1.16b
    add      v18.16b, v18.16b, v2.16b
    add      v19.16b, v19.16b, v3.16b
    ldp      q0, q1, [x13, #128]
    ldp      q2, q3, [x13, #160]
    add      v20.16b, v20.16b, v4.16b
    add      v21.16b, v21.16b, v5.16b
    add      v22.16b, v22.16b, v6.16b
    add      v23.16b, v23.16b, v7.16b
    ldp      q4, q5, [x13, #192]
    ldp      q6, q7, [x13, #224]
    add      v24.16b, v24.16b, v0.16b
    add      v25.16b, v25.16b, v1.16b
    add      v26.16b, v26.16b, v2.16b
    add      v27.16b, v27.16b, v3.16b
    add      v28.16b, v28.16b, v4.16b
    add      v29.16b, v29.16b, v5.16b
    add      v30.16b, v30.16b, v6.16b
    add      v31.16b, v31.16b, v7.16b
    subs     w14, w14, #1
    b.ne     .Lsparse_plus_loop

.Lsparse_minus_entry:
    cbz      w15, .Lsparse_flush_decide
.Lsparse_minus_loop:
    ldrb     w12, [x5], #1
    sub      x13, x11, x12
    ldp      q0, q1, [x13, #0]
    ldp      q2, q3, [x13, #32]
    ldp      q4, q5, [x13, #64]
    ldp      q6, q7, [x13, #96]
    sub      v16.16b, v16.16b, v0.16b
    sub      v17.16b, v17.16b, v1.16b
    sub      v18.16b, v18.16b, v2.16b
    sub      v19.16b, v19.16b, v3.16b
    ldp      q0, q1, [x13, #128]
    ldp      q2, q3, [x13, #160]
    sub      v20.16b, v20.16b, v4.16b
    sub      v21.16b, v21.16b, v5.16b
    sub      v22.16b, v22.16b, v6.16b
    sub      v23.16b, v23.16b, v7.16b
    ldp      q4, q5, [x13, #192]
    ldp      q6, q7, [x13, #224]
    sub      v24.16b, v24.16b, v0.16b
    sub      v25.16b, v25.16b, v1.16b
    sub      v26.16b, v26.16b, v2.16b
    sub      v27.16b, v27.16b, v3.16b
    sub      v28.16b, v28.16b, v4.16b
    sub      v29.16b, v29.16b, v5.16b
    sub      v30.16b, v30.16b, v6.16b
    sub      v31.16b, v31.16b, v7.16b
    subs     w15, w15, #1
    b.ne     .Lsparse_minus_loop

.Lsparse_flush_decide:
    orr      w12, w4, w6
    mov      x13, x0
    mov      x14, x1
    cbnz     w12, .Lsparse_flush_nocheck

    movi     v6.4s, #0
    movi     v7.4s, #0

    sxtl     v0.8h, v16.8b
    sxtl2    v1.8h, v16.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v17.8b
    sxtl2    v1.8h, v17.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v18.8b
    sxtl2    v1.8h, v18.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v19.8b
    sxtl2    v1.8h, v19.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v20.8b
    sxtl2    v1.8h, v20.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v21.8b
    sxtl2    v1.8h, v21.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v22.8b
    sxtl2    v1.8h, v22.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v23.8b
    sxtl2    v1.8h, v23.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v24.8b
    sxtl2    v1.8h, v24.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v25.8b
    sxtl2    v1.8h, v25.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v26.8b
    sxtl2    v1.8h, v26.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v27.8b
    sxtl2    v1.8h, v27.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v28.8b
    sxtl2    v1.8h, v28.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v29.8b
    sxtl2    v1.8h, v29.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v30.8b
    sxtl2    v1.8h, v30.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    sxtl     v0.8h, v31.8b
    sxtl2    v1.8h, v31.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    abs      v2.4s, v2.4s
    abs      v3.4s, v3.4s
    abs      v4.4s, v4.4s
    abs      v5.4s, v5.4s
    umax     v2.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umax     v6.4s, v6.4s, v2.4s
    umax     v7.4s, v7.4s, v4.4s
    umax     v6.4s, v6.4s, v7.4s
    umaxv    s6, v6.4s
    fmov     w9, s6
    cmp      w9, w8
    cset     w0, hs
    ret

.Lsparse_flush_nocheck:

    sxtl     v0.8h, v16.8b
    sxtl2    v1.8h, v16.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v17.8b
    sxtl2    v1.8h, v17.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v18.8b
    sxtl2    v1.8h, v18.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v19.8b
    sxtl2    v1.8h, v19.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v20.8b
    sxtl2    v1.8h, v20.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v21.8b
    sxtl2    v1.8h, v21.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v22.8b
    sxtl2    v1.8h, v22.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v23.8b
    sxtl2    v1.8h, v23.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v24.8b
    sxtl2    v1.8h, v24.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v25.8b
    sxtl2    v1.8h, v25.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v26.8b
    sxtl2    v1.8h, v26.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v27.8b
    sxtl2    v1.8h, v27.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v28.8b
    sxtl2    v1.8h, v28.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v29.8b
    sxtl2    v1.8h, v29.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v30.8b
    sxtl2    v1.8h, v30.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    sxtl     v0.8h, v31.8b
    sxtl2    v1.8h, v31.16b
    ldp      q2, q3, [x14], #64
    ldp      q4, q5, [x14, #-32]
    saddw    v2.4s, v2.4s, v0.4h
    saddw2   v3.4s, v3.4s, v0.8h
    saddw    v4.4s, v4.4s, v1.4h
    saddw2   v5.4s, v5.4s, v1.8h
    stp      q2, q3, [x13], #64
    stp      q4, q5, [x13, #-32]
    mov      x1, x0
    b        .Lsparse_chunk
TURKEY_ASM_END turkey_mldsa_sparse_cs_add_check_neon
.macro DECOMP44_16 dst_u8
    ldp      q0, q1, [x3, #0]
    ldp      q2, q3, [x3, #32]
    add      x3, x3, #64

    srshr    v4.4s,  v0.4s, #23
    srshr    v5.4s,  v1.4s, #23
    srshr    v6.4s,  v2.4s, #23
    srshr    v7.4s,  v3.4s, #23
    mls      v0.4s,  v4.4s, v31.4s
    mls      v1.4s,  v5.4s, v31.4s
    mls      v2.4s,  v6.4s, v31.4s
    mls      v3.4s,  v7.4s, v31.4s
    cmlt     v4.4s,  v0.4s, #0
    cmlt     v5.4s,  v1.4s, #0
    cmlt     v6.4s,  v2.4s, #0
    cmlt     v7.4s,  v3.4s, #0
    and      v4.16b, v4.16b, v31.16b
    and      v5.16b, v5.16b, v31.16b
    and      v6.16b, v6.16b, v31.16b
    and      v7.16b, v7.16b, v31.16b
    add      v0.4s,  v0.4s, v4.4s
    add      v1.4s,  v1.4s, v5.4s
    add      v2.4s,  v2.4s, v6.4s
    add      v3.4s,  v3.4s, v7.4s

    add      v4.4s,  v0.4s, v30.4s
    add      v5.4s,  v1.4s, v30.4s
    add      v6.4s,  v2.4s, v30.4s
    add      v7.4s,  v3.4s, v30.4s
    sshr     v4.4s,  v4.4s, #7
    sshr     v5.4s,  v5.4s, #7
    sshr     v6.4s,  v6.4s, #7
    sshr     v7.4s,  v7.4s, #7
    /* sqrdmulh(x, 11275*128) == (x*11275 + 2^23) >> 24 for all r in [0, q-1]. */
    sqrdmulh v4.4s,  v4.4s, v29.4s
    sqrdmulh v5.4s,  v5.4s, v29.4s
    sqrdmulh v6.4s,  v6.4s, v29.4s
    sqrdmulh v7.4s,  v7.4s, v29.4s
    cmgt     v16.4s, v4.4s, v28.4s
    cmgt     v17.4s, v5.4s, v28.4s
    cmgt     v18.4s, v6.4s, v28.4s
    cmgt     v19.4s, v7.4s, v28.4s
    bic      v4.16b, v4.16b, v16.16b
    bic      v5.16b, v5.16b, v17.16b
    bic      v6.16b, v6.16b, v18.16b
    bic      v7.16b, v7.16b, v19.16b

    mls      v0.4s,  v4.4s, v27.4s
    mls      v1.4s,  v5.4s, v27.4s
    mls      v2.4s,  v6.4s, v27.4s
    mls      v3.4s,  v7.4s, v27.4s
    stp      q4, q5, [x1, #0]
    stp      q6, q7, [x1, #32]
    add      x1, x1, #64

    cmgt     v16.4s, v0.4s, v26.4s
    cmgt     v17.4s, v1.4s, v26.4s
    cmgt     v18.4s, v2.4s, v26.4s
    cmgt     v19.4s, v3.4s, v26.4s
    and      v16.16b, v16.16b, v31.16b
    and      v17.16b, v17.16b, v31.16b
    and      v18.16b, v18.16b, v31.16b
    and      v19.16b, v19.16b, v31.16b
    sub      v0.4s,  v0.4s, v16.4s
    sub      v1.4s,  v1.4s, v17.4s
    sub      v2.4s,  v2.4s, v18.4s
    sub      v3.4s,  v3.4s, v19.4s
    stp      q0, q1, [x0, #0]
    stp      q2, q3, [x0, #32]
    add      x0, x0, #64

    uzp1     v4.8h, v4.8h, v5.8h
    uzp1     v6.8h, v6.8h, v7.8h
    uzp1     \dst_u8\().16b, v4.16b, v6.16b
.endm

TURKEY_ASM_FUNC turkey_mldsa_decompose_pack_w1_g95232_neon
    LOAD_VQ  v31, w8
    movi     v30.4s, #127
    mov      w8, #0x0580
    movk     w8, #0x0016, lsl #16
    dup      v29.4s, w8
    movi     v28.4s, #43
    mov      w8, #0xE800
    movk     w8, #0x0002, lsl #16
    dup      v27.4s, w8
    mov      w8, #0xF000
    movk     w8, #0x003F, lsl #16
    dup      v26.4s, w8
    mov      x4, #4

.Ldec44_loop:
    DECOMP44_16 v22
    DECOMP44_16 v23
    DECOMP44_16 v24
    DECOMP44_16 v25

    uzp1     v16.16b, v22.16b, v23.16b
    uzp2     v17.16b, v22.16b, v23.16b
    uzp1     v18.16b, v24.16b, v25.16b
    uzp2     v19.16b, v24.16b, v25.16b
    uzp1     v0.16b,  v16.16b, v18.16b
    uzp2     v2.16b,  v16.16b, v18.16b
    uzp1     v1.16b,  v17.16b, v19.16b
    uzp2     v3.16b,  v17.16b, v19.16b

    ushr     v4.16b, v1.16b, #2
    ushr     v5.16b, v2.16b, #4
    sli      v0.16b, v1.16b, #6
    sli      v4.16b, v2.16b, #4
    sli      v5.16b, v3.16b, #2
    mov      v1.16b, v4.16b
    mov      v2.16b, v5.16b
    st3      {v0.16b, v1.16b, v2.16b}, [x2], #48

    subs     x4, x4, #1
    b.ne     .Ldec44_loop
    ret
TURKEY_ASM_END turkey_mldsa_decompose_pack_w1_g95232_neon

.macro DECOMP65_16 dst_u8
    ldp      q0, q1, [x3, #0]
    ldp      q2, q3, [x3, #32]
    add      x3, x3, #64

    srshr    v4.4s,  v0.4s, #23
    srshr    v5.4s,  v1.4s, #23
    srshr    v6.4s,  v2.4s, #23
    srshr    v7.4s,  v3.4s, #23
    mls      v0.4s,  v4.4s, v31.4s
    mls      v1.4s,  v5.4s, v31.4s
    mls      v2.4s,  v6.4s, v31.4s
    mls      v3.4s,  v7.4s, v31.4s
    cmlt     v4.4s,  v0.4s, #0
    cmlt     v5.4s,  v1.4s, #0
    cmlt     v6.4s,  v2.4s, #0
    cmlt     v7.4s,  v3.4s, #0
    and      v4.16b, v4.16b, v31.16b
    and      v5.16b, v5.16b, v31.16b
    and      v6.16b, v6.16b, v31.16b
    and      v7.16b, v7.16b, v31.16b
    add      v0.4s,  v0.4s, v4.4s
    add      v1.4s,  v1.4s, v5.4s
    add      v2.4s,  v2.4s, v6.4s
    add      v3.4s,  v3.4s, v7.4s

    add      v4.4s,  v0.4s, v30.4s
    add      v5.4s,  v1.4s, v30.4s
    add      v6.4s,  v2.4s, v30.4s
    add      v7.4s,  v3.4s, v30.4s
    sshr     v4.4s,  v4.4s, #7
    sshr     v5.4s,  v5.4s, #7
    sshr     v6.4s,  v6.4s, #7
    sshr     v7.4s,  v7.4s, #7
    /* sqrdmulh(x, 1025*512) == (x*1025 + 2^21) >> 22 for all r in [0, q-1]. */
    sqrdmulh v4.4s,  v4.4s, v29.4s
    sqrdmulh v5.4s,  v5.4s, v29.4s
    sqrdmulh v6.4s,  v6.4s, v29.4s
    sqrdmulh v7.4s,  v7.4s, v29.4s
    and      v4.16b, v4.16b, v28.16b
    and      v5.16b, v5.16b, v28.16b
    and      v6.16b, v6.16b, v28.16b
    and      v7.16b, v7.16b, v28.16b

    mls      v0.4s,  v4.4s, v27.4s
    mls      v1.4s,  v5.4s, v27.4s
    mls      v2.4s,  v6.4s, v27.4s
    mls      v3.4s,  v7.4s, v27.4s
    stp      q4, q5, [x1, #0]
    stp      q6, q7, [x1, #32]
    add      x1, x1, #64

    cmgt     v16.4s, v0.4s, v26.4s
    cmgt     v17.4s, v1.4s, v26.4s
    cmgt     v18.4s, v2.4s, v26.4s
    cmgt     v19.4s, v3.4s, v26.4s
    and      v16.16b, v16.16b, v31.16b
    and      v17.16b, v17.16b, v31.16b
    and      v18.16b, v18.16b, v31.16b
    and      v19.16b, v19.16b, v31.16b
    sub      v0.4s,  v0.4s, v16.4s
    sub      v1.4s,  v1.4s, v17.4s
    sub      v2.4s,  v2.4s, v18.4s
    sub      v3.4s,  v3.4s, v19.4s
    stp      q0, q1, [x0, #0]
    stp      q2, q3, [x0, #32]
    add      x0, x0, #64

    uzp1     v4.8h, v4.8h, v5.8h
    uzp1     v6.8h, v6.8h, v7.8h
    uzp1     \dst_u8\().16b, v4.16b, v6.16b
.endm

TURKEY_ASM_FUNC turkey_mldsa_decompose_pack_w1_g261888_neon
    LOAD_VQ  v31, w8
    movi     v30.4s, #127
    mov      w8, #0x0200
    movk     w8, #0x0008, lsl #16
    dup      v29.4s, w8
    movi     v28.4s, #15
    mov      w8, #0xFE00
    movk     w8, #0x0007, lsl #16
    dup      v27.4s, w8
    mov      w8, #0xF000
    movk     w8, #0x003F, lsl #16
    dup      v26.4s, w8
    mov      x4, #8

.Ldec65_loop:
    DECOMP65_16 v24
    DECOMP65_16 v25
    uzp1     v0.16b, v24.16b, v25.16b
    uzp2     v1.16b, v24.16b, v25.16b
    sli      v0.16b, v1.16b, #4
    str      q0, [x2], #16
    subs     x4, x4, #1
    b.ne     .Ldec65_loop
    ret
TURKEY_ASM_END turkey_mldsa_decompose_pack_w1_g261888_neon

TURKEY_ASM_FUNC turkey_mldsa_make_hint_add_neon
    dup      v28.4s, w4
    neg      w8, w4
    dup      v29.4s, w8
    movi     v30.16b, #1
    movi     v31.16b, #0
    mov      x5, #16

.Lmhint_loop:
    ldp      q0, q1, [x1, #0]
    ldp      q4, q5, [x2, #0]
    ldp      q2, q3, [x1, #32]
    ldp      q6, q7, [x2, #32]
    add      x1, x1, #64
    add      x2, x2, #64
    add      v0.4s, v0.4s, v4.4s
    add      v1.4s, v1.4s, v5.4s
    add      v2.4s, v2.4s, v6.4s
    add      v3.4s, v3.4s, v7.4s

    ldp      q16, q17, [x3, #0]
    ldp      q18, q19, [x3, #32]
    add      x3, x3, #64

    abs      v4.4s, v0.4s
    abs      v5.4s, v1.4s
    abs      v6.4s, v2.4s
    abs      v7.4s, v3.4s
    cmhi     v4.4s, v4.4s, v28.4s
    cmhi     v5.4s, v5.4s, v28.4s
    cmhi     v6.4s, v6.4s, v28.4s
    cmhi     v7.4s, v7.4s, v28.4s

    cmeq     v0.4s, v0.4s, v29.4s
    cmeq     v1.4s, v1.4s, v29.4s
    cmeq     v2.4s, v2.4s, v29.4s
    cmeq     v3.4s, v3.4s, v29.4s
    cmtst    v16.4s, v16.4s, v16.4s
    cmtst    v17.4s, v17.4s, v17.4s
    cmtst    v18.4s, v18.4s, v18.4s
    cmtst    v19.4s, v19.4s, v19.4s
    and      v0.16b, v0.16b, v16.16b
    and      v1.16b, v1.16b, v17.16b
    and      v2.16b, v2.16b, v18.16b
    and      v3.16b, v3.16b, v19.16b

    orr      v0.16b, v4.16b, v0.16b
    orr      v1.16b, v5.16b, v1.16b
    orr      v2.16b, v6.16b, v2.16b
    orr      v3.16b, v7.16b, v3.16b

    uzp1     v0.8h, v0.8h, v1.8h
    uzp1     v2.8h, v2.8h, v3.8h
    uzp1     v0.16b, v0.16b, v2.16b
    and      v0.16b, v0.16b, v30.16b
    str      q0, [x0], #16
    add      v31.16b, v31.16b, v0.16b

    subs     x5, x5, #1
    b.ne     .Lmhint_loop

    uaddlv   h31, v31.16b
    umov     w0, v31.h[0]
    ret
TURKEY_ASM_END turkey_mldsa_make_hint_add_neon

TURKEY_ASM_FUNC turkey_mldsa_verify_w1_g95232_neon
    sub      sp, sp, #256
    LOAD_VQ  v31, w8
    movi     v30.4s, #127
    mov      w8, #0x0580
    movk     w8, #0x0016, lsl #16
    dup      v29.4s, w8
    movi     v28.16b, #43
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(shuf_s32_to_u8)
    ldr      q27, [x9]

    mov      x4, x1
    mov      x5, sp
    mov      x6, #16
.Lvw44_high:
    ldp      q0, q1, [x4, #0]
    ldp      q2, q3, [x4, #32]
    srshr    v4.4s, v0.4s, #23
    srshr    v5.4s, v1.4s, #23
    srshr    v6.4s, v2.4s, #23
    srshr    v7.4s, v3.4s, #23
    mls      v0.4s, v4.4s, v31.4s
    mls      v1.4s, v5.4s, v31.4s
    mls      v2.4s, v6.4s, v31.4s
    mls      v3.4s, v7.4s, v31.4s
    cmlt     v4.4s, v0.4s, #0
    cmlt     v5.4s, v1.4s, #0
    cmlt     v6.4s, v2.4s, #0
    cmlt     v7.4s, v3.4s, #0
    and      v4.16b, v4.16b, v31.16b
    and      v5.16b, v5.16b, v31.16b
    and      v6.16b, v6.16b, v31.16b
    and      v7.16b, v7.16b, v31.16b
    add      v0.4s, v0.4s, v4.4s
    add      v1.4s, v1.4s, v5.4s
    add      v2.4s, v2.4s, v6.4s
    add      v3.4s, v3.4s, v7.4s
    stp      q0, q1, [x4], #64
    add      v0.4s, v0.4s, v30.4s
    add      v1.4s, v1.4s, v30.4s
    stp      q2, q3, [x4, #-32]
    add      v2.4s, v2.4s, v30.4s
    add      v3.4s, v3.4s, v30.4s
    sshr     v0.4s, v0.4s, #7
    sshr     v1.4s, v1.4s, #7
    sshr     v2.4s, v2.4s, #7
    sshr     v3.4s, v3.4s, #7
    sqrdmulh v0.4s, v0.4s, v29.4s
    sqrdmulh v1.4s, v1.4s, v29.4s
    sqrdmulh v2.4s, v2.4s, v29.4s
    sqrdmulh v3.4s, v3.4s, v29.4s
    tbl      v0.16b, {v0.16b, v1.16b, v2.16b, v3.16b}, v27.16b
    cmgt     v4.16b, v0.16b, v28.16b
    bic      v0.16b, v0.16b, v4.16b
    str      q0, [x5], #16
    subs     x6, x6, #1
    b.ne     .Lvw44_high

    cbz      x3, .Lvw44_pack
    mov      w8, #0xE800
    movk     w8, #0x0002, lsl #16
    mov      w10, #-8380417
    mov      w14, #43
.Lvw44_hint:
    ldrb     w4, [x2], #1
    ldr      w5, [x1, x4, lsl #2]
    ldrb     w6, [sp, x4]
    msub     w5, w6, w8, w5
    add      w7, w5, w10
    cmp      w5, #0x3FF, lsl #12
    csel     w5, w7, w5, gt
    cmp      w5, #0
    b.le     .Lvw44_dec
    add      w7, w6, #1
    cmp      w6, #43
    csel     w6, wzr, w7, eq
    b        .Lvw44_hstore
.Lvw44_dec:
    sub      w7, w6, #1
    cmp      w6, #0
    csel     w6, w14, w7, eq
.Lvw44_hstore:
    strb     w6, [sp, x4]
    subs     x3, x3, #1
    b.ne     .Lvw44_hint

.Lvw44_pack:
    mov      x5, sp
    mov      x6, #4
.Lvw44_ploop:
    ldp      q22, q23, [x5, #0]
    ldp      q24, q25, [x5, #32]
    add      x5, x5, #64
    uzp1     v16.16b, v22.16b, v23.16b
    uzp2     v17.16b, v22.16b, v23.16b
    uzp1     v18.16b, v24.16b, v25.16b
    uzp2     v19.16b, v24.16b, v25.16b
    uzp1     v0.16b,  v16.16b, v18.16b
    uzp2     v2.16b,  v16.16b, v18.16b
    uzp1     v1.16b,  v17.16b, v19.16b
    uzp2     v3.16b,  v17.16b, v19.16b
    ushr     v4.16b, v1.16b, #2
    ushr     v5.16b, v2.16b, #4
    sli      v0.16b, v1.16b, #6
    sli      v4.16b, v2.16b, #4
    sli      v5.16b, v3.16b, #2
    mov      v1.16b, v4.16b
    mov      v2.16b, v5.16b
    st3      {v0.16b, v1.16b, v2.16b}, [x0], #48
    subs     x6, x6, #1
    b.ne     .Lvw44_ploop

    movi     v0.16b, #0
    stp      q0, q0, [sp, #0]
    stp      q0, q0, [sp, #32]
    stp      q0, q0, [sp, #64]
    stp      q0, q0, [sp, #96]
    stp      q0, q0, [sp, #128]
    stp      q0, q0, [sp, #160]
    stp      q0, q0, [sp, #192]
    stp      q0, q0, [sp, #224]
    add      sp, sp, #256
    ret
TURKEY_ASM_END turkey_mldsa_verify_w1_g95232_neon

/*
 * void turkey_mldsa_verify_w1_g261888_neon(...)
 * Uses a 256 B stack buffer, wiped.
 */
TURKEY_ASM_FUNC turkey_mldsa_verify_w1_g261888_neon
    sub      sp, sp, #256
    LOAD_VQ  v31, w8
    movi     v30.4s, #127
    mov      w8, #0x0200
    movk     w8, #0x0008, lsl #16
    dup      v29.4s, w8
    movi     v28.16b, #15
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(shuf_s32_to_u8)
    ldr      q27, [x9]

    mov      x4, x1
    mov      x5, sp
    mov      x6, #16
.Lvw65_high:
    ldp      q0, q1, [x4, #0]
    ldp      q2, q3, [x4, #32]
    srshr    v4.4s, v0.4s, #23
    srshr    v5.4s, v1.4s, #23
    srshr    v6.4s, v2.4s, #23
    srshr    v7.4s, v3.4s, #23
    mls      v0.4s, v4.4s, v31.4s
    mls      v1.4s, v5.4s, v31.4s
    mls      v2.4s, v6.4s, v31.4s
    mls      v3.4s, v7.4s, v31.4s
    cmlt     v4.4s, v0.4s, #0
    cmlt     v5.4s, v1.4s, #0
    cmlt     v6.4s, v2.4s, #0
    cmlt     v7.4s, v3.4s, #0
    and      v4.16b, v4.16b, v31.16b
    and      v5.16b, v5.16b, v31.16b
    and      v6.16b, v6.16b, v31.16b
    and      v7.16b, v7.16b, v31.16b
    add      v0.4s, v0.4s, v4.4s
    add      v1.4s, v1.4s, v5.4s
    add      v2.4s, v2.4s, v6.4s
    add      v3.4s, v3.4s, v7.4s
    stp      q0, q1, [x4], #64
    add      v0.4s, v0.4s, v30.4s
    add      v1.4s, v1.4s, v30.4s
    stp      q2, q3, [x4, #-32]
    add      v2.4s, v2.4s, v30.4s
    add      v3.4s, v3.4s, v30.4s
    sshr     v0.4s, v0.4s, #7
    sshr     v1.4s, v1.4s, #7
    sshr     v2.4s, v2.4s, #7
    sshr     v3.4s, v3.4s, #7
    sqrdmulh v0.4s, v0.4s, v29.4s
    sqrdmulh v1.4s, v1.4s, v29.4s
    sqrdmulh v2.4s, v2.4s, v29.4s
    sqrdmulh v3.4s, v3.4s, v29.4s
    tbl      v0.16b, {v0.16b, v1.16b, v2.16b, v3.16b}, v27.16b
    and      v0.16b, v0.16b, v28.16b
    str      q0, [x5], #16
    subs     x6, x6, #1
    b.ne     .Lvw65_high

    cbz      x3, .Lvw65_pack
    mov      w8, #0xFE00
    movk     w8, #0x0007, lsl #16
    mov      w10, #-8380417
.Lvw65_hint:
    ldrb     w4, [x2], #1
    ldr      w5, [x1, x4, lsl #2]
    ldrb     w6, [sp, x4]
    msub     w5, w6, w8, w5
    add      w7, w5, w10
    cmp      w5, #0x3FF, lsl #12
    csel     w5, w7, w5, gt
    cmp      w5, #0
    add      w7, w6, #15
    csinc    w6, w7, w6, le
    and      w6, w6, #15
    strb     w6, [sp, x4]
    subs     x3, x3, #1
    b.ne     .Lvw65_hint

.Lvw65_pack:
    mov      x5, sp
    add      x6, sp, #64
    add      x7, sp, #128
    add      x8, sp, #192
    ld2      {v0.16b,  v1.16b},  [x5], #32
    ld2      {v4.16b,  v5.16b},  [x6], #32
    ld2      {v16.16b, v17.16b}, [x7], #32
    ld2      {v20.16b, v21.16b}, [x8], #32
    sli      v0.16b,  v1.16b,  #4
    sli      v4.16b,  v5.16b,  #4
    ld2      {v2.16b,  v3.16b},  [x5]
    ld2      {v6.16b,  v7.16b},  [x6]
    sli      v16.16b, v17.16b, #4
    sli      v20.16b, v21.16b, #4
    ld2      {v18.16b, v19.16b}, [x7]
    ld2      {v22.16b, v23.16b}, [x8]
    sli      v2.16b,  v3.16b,  #4
    sli      v6.16b,  v7.16b,  #4
    stp      q0,  q2,  [x0, #0]
    sli      v18.16b, v19.16b, #4
    sli      v22.16b, v23.16b, #4
    stp      q4,  q6,  [x0, #32]
    stp      q16, q18, [x0, #64]
    stp      q20, q22, [x0, #96]

    movi     v0.16b, #0
    stp      q0, q0, [sp, #0]
    stp      q0, q0, [sp, #32]
    stp      q0, q0, [sp, #64]
    stp      q0, q0, [sp, #96]
    stp      q0, q0, [sp, #128]
    stp      q0, q0, [sp, #160]
    stp      q0, q0, [sp, #192]
    stp      q0, q0, [sp, #224]
    add      sp, sp, #256
    ret
TURKEY_ASM_END turkey_mldsa_verify_w1_g261888_neon
TURKEY_ASM_FUNC turkey_mldsa_poly_power2round_neon
    LOAD_VQ  v31, w8
    mov      w8, #4095
    dup      v30.4s, w8
    mov      x2, #16

.Lp2r_loop:
    ldp      q0, q1, [x1, #0]
    ldp      q2, q3, [x1, #32]

    srshr    v4.4s, v0.4s, #23
    srshr    v5.4s, v1.4s, #23
    srshr    v6.4s, v2.4s, #23
    srshr    v7.4s, v3.4s, #23
    mls      v0.4s, v4.4s, v31.4s
    mls      v1.4s, v5.4s, v31.4s
    mls      v2.4s, v6.4s, v31.4s
    mls      v3.4s, v7.4s, v31.4s

    cmlt     v4.4s, v0.4s, #0
    cmlt     v5.4s, v1.4s, #0
    cmlt     v6.4s, v2.4s, #0
    cmlt     v7.4s, v3.4s, #0
    and      v4.16b, v4.16b, v31.16b
    and      v5.16b, v5.16b, v31.16b
    and      v6.16b, v6.16b, v31.16b
    and      v7.16b, v7.16b, v31.16b
    add      v0.4s, v0.4s, v4.4s
    add      v1.4s, v1.4s, v5.4s
    add      v2.4s, v2.4s, v6.4s
    add      v3.4s, v3.4s, v7.4s

    add      v4.4s, v0.4s, v30.4s
    add      v5.4s, v1.4s, v30.4s
    add      v6.4s, v2.4s, v30.4s
    add      v7.4s, v3.4s, v30.4s
    sshr     v4.4s, v4.4s, #13
    sshr     v5.4s, v5.4s, #13
    sshr     v6.4s, v6.4s, #13
    sshr     v7.4s, v7.4s, #13

    shl      v16.4s, v4.4s, #13
    shl      v17.4s, v5.4s, #13
    shl      v18.4s, v6.4s, #13
    shl      v19.4s, v7.4s, #13
    sub      v0.4s, v0.4s, v16.4s
    sub      v1.4s, v1.4s, v17.4s
    sub      v2.4s, v2.4s, v18.4s
    sub      v3.4s, v3.4s, v19.4s

    stp      q4, q5, [x0, #0]
    stp      q6, q7, [x0, #32]
    stp      q0, q1, [x1, #0]
    stp      q2, q3, [x1, #32]
    add      x0, x0, #64
    add      x1, x1, #64
    subs     x2, x2, #1
    b.ne     .Lp2r_loop
    ret
TURKEY_ASM_END turkey_mldsa_poly_power2round_neon

TURKEY_ASM_FUNC turkey_mldsa_polyz17_unpack_neon
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shuf_z17_main)
    ldp      q28, q29, [x2, #0]
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shr_0246)
    ldr      q30, [x2]
    mov      w8, #0xFFFF
    movk     w8, #0x0003, lsl #16
    dup      v27.4s, w8
    mov      w8, #0x20000
    dup      v31.4s, w8
    mov      x3, #15

.Lz17u_loop:
    ldr      q0, [x1, #0]
    ldr      q1, [x1, #9]
    ldr      q2, [x1, #18]
    ldr      q3, [x1, #27]
    add      x1, x1, #36
    tbl      v0.16b, {v0.16b}, v28.16b
    tbl      v1.16b, {v1.16b}, v28.16b
    tbl      v2.16b, {v2.16b}, v28.16b
    tbl      v3.16b, {v3.16b}, v28.16b
    ushl     v0.4s, v0.4s, v30.4s
    ushl     v1.4s, v1.4s, v30.4s
    ushl     v2.4s, v2.4s, v30.4s
    ushl     v3.4s, v3.4s, v30.4s
    and      v0.16b, v0.16b, v27.16b
    and      v1.16b, v1.16b, v27.16b
    and      v2.16b, v2.16b, v27.16b
    and      v3.16b, v3.16b, v27.16b
    sub      v0.4s, v31.4s, v0.4s
    sub      v1.4s, v31.4s, v1.4s
    sub      v2.4s, v31.4s, v2.4s
    sub      v3.4s, v31.4s, v3.4s
    stp      q0, q1, [x0, #0]
    stp      q2, q3, [x0, #32]
    add      x0, x0, #64
    subs     x3, x3, #1
    b.ne     .Lz17u_loop

    ldr      q0, [x1, #0]
    ldr      q1, [x1, #9]
    ldr      q2, [x1, #18]
    ldr      q3, [x1, #20]
    tbl      v0.16b, {v0.16b}, v28.16b
    tbl      v1.16b, {v1.16b}, v28.16b
    tbl      v2.16b, {v2.16b}, v28.16b
    tbl      v3.16b, {v3.16b}, v29.16b
    ushl     v0.4s, v0.4s, v30.4s
    ushl     v1.4s, v1.4s, v30.4s
    ushl     v2.4s, v2.4s, v30.4s
    ushl     v3.4s, v3.4s, v30.4s
    and      v0.16b, v0.16b, v27.16b
    and      v1.16b, v1.16b, v27.16b
    and      v2.16b, v2.16b, v27.16b
    and      v3.16b, v3.16b, v27.16b
    sub      v0.4s, v31.4s, v0.4s
    sub      v1.4s, v31.4s, v1.4s
    sub      v2.4s, v31.4s, v2.4s
    sub      v3.4s, v31.4s, v3.4s
    stp      q0, q1, [x0, #0]
    stp      q2, q3, [x0, #32]
    ret
TURKEY_ASM_END turkey_mldsa_polyz17_unpack_neon

TURKEY_ASM_FUNC turkey_mldsa_polyz19_unpack_neon
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shuf_z19_main)
    ldp      q28, q29, [x2, #0]
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shr_0404)
    ldr      q30, [x2]
    mov      w8, #0xFFFF
    movk     w8, #0x000F, lsl #16
    dup      v27.4s, w8
    mov      w8, #0x80000
    dup      v31.4s, w8
    mov      x3, #15

.Lz19u_loop:
    ldr      q0, [x1, #0]
    ldr      q1, [x1, #10]
    ldr      q2, [x1, #20]
    ldr      q3, [x1, #30]
    add      x1, x1, #40
    tbl      v0.16b, {v0.16b}, v28.16b
    tbl      v1.16b, {v1.16b}, v28.16b
    tbl      v2.16b, {v2.16b}, v28.16b
    tbl      v3.16b, {v3.16b}, v28.16b
    ushl     v0.4s, v0.4s, v30.4s
    ushl     v1.4s, v1.4s, v30.4s
    ushl     v2.4s, v2.4s, v30.4s
    ushl     v3.4s, v3.4s, v30.4s
    and      v0.16b, v0.16b, v27.16b
    and      v1.16b, v1.16b, v27.16b
    and      v2.16b, v2.16b, v27.16b
    and      v3.16b, v3.16b, v27.16b
    sub      v0.4s, v31.4s, v0.4s
    sub      v1.4s, v31.4s, v1.4s
    sub      v2.4s, v31.4s, v2.4s
    sub      v3.4s, v31.4s, v3.4s
    stp      q0, q1, [x0, #0]
    stp      q2, q3, [x0, #32]
    add      x0, x0, #64
    subs     x3, x3, #1
    b.ne     .Lz19u_loop

    ldr      q0, [x1, #0]
    ldr      q1, [x1, #10]
    ldr      q2, [x1, #20]
    ldr      q3, [x1, #24]
    tbl      v0.16b, {v0.16b}, v28.16b
    tbl      v1.16b, {v1.16b}, v28.16b
    tbl      v2.16b, {v2.16b}, v28.16b
    tbl      v3.16b, {v3.16b}, v29.16b
    ushl     v0.4s, v0.4s, v30.4s
    ushl     v1.4s, v1.4s, v30.4s
    ushl     v2.4s, v2.4s, v30.4s
    ushl     v3.4s, v3.4s, v30.4s
    and      v0.16b, v0.16b, v27.16b
    and      v1.16b, v1.16b, v27.16b
    and      v2.16b, v2.16b, v27.16b
    and      v3.16b, v3.16b, v27.16b
    sub      v0.4s, v31.4s, v0.4s
    sub      v1.4s, v31.4s, v1.4s
    sub      v2.4s, v31.4s, v2.4s
    sub      v3.4s, v31.4s, v3.4s
    stp      q0, q1, [x0, #0]
    stp      q2, q3, [x0, #32]
    ret
TURKEY_ASM_END turkey_mldsa_polyz19_unpack_neon

TURKEY_ASM_FUNC turkey_mldsa_polyz17_pack_neon
    mov      w8, #0x20000
    dup      v31.4s, w8
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shuf_z17p_0)
    ldp      q28, q29, [x2, #0]
    ldr      q30, [x2, #32]
    mov      x3, #16

.Lz17p_loop:
    ldp      q4, q5, [x1, #0]
    ldp      q6, q7, [x1, #32]
    add      x1, x1, #64
    sub      v4.4s, v31.4s, v4.4s
    sub      v5.4s, v31.4s, v5.4s
    sub      v6.4s, v31.4s, v6.4s
    sub      v7.4s, v31.4s, v7.4s

    ushr     v16.2d, v4.2d, #32
    ushr     v17.2d, v5.2d, #32
    ushr     v18.2d, v6.2d, #32
    ushr     v19.2d, v7.2d, #32
    sli      v4.2d, v16.2d, #18
    sli      v5.2d, v17.2d, #18
    sli      v6.2d, v18.2d, #18
    sli      v7.2d, v19.2d, #18

    uzp1     v0.2d, v4.2d, v5.2d
    uzp2     v16.2d, v4.2d, v5.2d
    uzp1     v2.2d, v6.2d, v7.2d
    uzp2     v17.2d, v6.2d, v7.2d
    sli      v0.2d, v16.2d, #36
    ushr     v1.2d, v16.2d, #28
    sli      v2.2d, v17.2d, #36
    ushr     v3.2d, v17.2d, #28

    tbl      v4.16b, {v0.16b, v1.16b}, v28.16b
    tbl      v5.16b, {v0.16b, v1.16b, v2.16b, v3.16b}, v29.16b
    tbl      v6.16b, {v2.16b, v3.16b}, v30.16b
    stp      q4, q5, [x0, #0]
    str      s6, [x0, #32]
    add      x0, x0, #36
    subs     x3, x3, #1
    b.ne     .Lz17p_loop
    ret
TURKEY_ASM_END turkey_mldsa_polyz17_pack_neon

TURKEY_ASM_FUNC turkey_mldsa_polyz19_pack_neon
    mov      w8, #0x80000
    dup      v31.4s, w8
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shuf_p40_0)
    ldp      q28, q30, [x2, #0]
    mov      x3, #16

.Lz19p_loop:
    ldp      q0, q1, [x1, #0]
    ldp      q2, q3, [x1, #32]
    add      x1, x1, #64
    sub      v0.4s, v31.4s, v0.4s
    sub      v1.4s, v31.4s, v1.4s
    sub      v2.4s, v31.4s, v2.4s
    sub      v3.4s, v31.4s, v3.4s

    ushr     v4.2d, v0.2d, #32
    ushr     v5.2d, v1.2d, #32
    ushr     v6.2d, v2.2d, #32
    ushr     v7.2d, v3.2d, #32
    sli      v0.2d, v4.2d, #20
    sli      v1.2d, v5.2d, #20
    sli      v2.2d, v6.2d, #20
    sli      v3.2d, v7.2d, #20

    tbl      v4.16b, {v0.16b, v1.16b}, v28.16b
    tbl      v5.16b, {v1.16b, v2.16b}, v28.16b
    tbl      v6.16b, {v2.16b, v3.16b}, v30.16b
    str      q4, [x0, #0]
    str      q5, [x0, #10]
    str      q6, [x0, #24]
    add      x0, x0, #40
    subs     x3, x3, #1
    b.ne     .Lz19p_loop
    ret
TURKEY_ASM_END turkey_mldsa_polyz19_pack_neon

TURKEY_ASM_FUNC turkey_mldsa_polyt1_pack_neon
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shuf_p40_0)
    ldp      q28, q30, [x2, #0]
    mov      x3, #8

.Lt1p_loop:
    ldp      q4, q5, [x1, #0]
    ldp      q6, q7, [x1, #32]
    uzp1     v0.4s, v4.4s, v5.4s
    uzp2     v16.4s, v4.4s, v5.4s
    uzp1     v1.4s, v6.4s, v7.4s
    uzp2     v17.4s, v6.4s, v7.4s
    sli      v0.4s, v16.4s, #10
    sli      v1.4s, v17.4s, #10

    ldp      q4, q5, [x1, #64]
    ldp      q6, q7, [x1, #96]
    add      x1, x1, #128
    uzp1     v2.4s, v4.4s, v5.4s
    uzp2     v18.4s, v4.4s, v5.4s
    uzp1     v3.4s, v6.4s, v7.4s
    uzp2     v19.4s, v6.4s, v7.4s
    sli      v2.4s, v18.4s, #10
    sli      v3.4s, v19.4s, #10

    ushr     v4.2d, v0.2d, #32
    ushr     v5.2d, v1.2d, #32
    ushr     v6.2d, v2.2d, #32
    ushr     v7.2d, v3.2d, #32
    sli      v0.2d, v4.2d, #20
    sli      v1.2d, v5.2d, #20
    sli      v2.2d, v6.2d, #20
    sli      v3.2d, v7.2d, #20

    tbl      v4.16b, {v0.16b, v1.16b}, v28.16b
    tbl      v5.16b, {v1.16b, v2.16b}, v28.16b
    tbl      v6.16b, {v2.16b, v3.16b}, v30.16b
    str      q4, [x0, #0]
    str      q5, [x0, #10]
    str      q6, [x0, #24]
    add      x0, x0, #40
    subs     x3, x3, #1
    b.ne     .Lt1p_loop
    ret
TURKEY_ASM_END turkey_mldsa_polyt1_pack_neon

TURKEY_ASM_FUNC turkey_mldsa_polyt1_unpack_neon
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shuf_t1_unp_lo)
    ldp      q26, q27, [x2, #0]
    ldp      q28, q29, [x2, #32]
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shr_0246)
    ldr      q30, [x2]
    mov      w8, #0x3FF
    dup      v31.4s, w8
    mov      x3, #15

.Lt1u_loop:
    ldr      q0, [x1, #0]
    ldr      q3, [x1, #10]
    add      x1, x1, #20
    tbl      v1.16b, {v0.16b}, v26.16b
    tbl      v2.16b, {v0.16b}, v27.16b
    tbl      v4.16b, {v3.16b}, v26.16b
    tbl      v5.16b, {v3.16b}, v27.16b
    ushl     v1.4s, v1.4s, v30.4s
    ushl     v2.4s, v2.4s, v30.4s
    ushl     v4.4s, v4.4s, v30.4s
    ushl     v5.4s, v5.4s, v30.4s
    and      v1.16b, v1.16b, v31.16b
    and      v2.16b, v2.16b, v31.16b
    and      v4.16b, v4.16b, v31.16b
    and      v5.16b, v5.16b, v31.16b
    stp      q1, q2, [x0, #0]
    stp      q4, q5, [x0, #32]
    add      x0, x0, #64
    subs     x3, x3, #1
    b.ne     .Lt1u_loop

    ldr      q0, [x1, #0]
    ldr      q3, [x1, #4]
    tbl      v1.16b, {v0.16b}, v26.16b
    tbl      v2.16b, {v0.16b}, v27.16b
    tbl      v4.16b, {v3.16b}, v28.16b
    tbl      v5.16b, {v3.16b}, v29.16b
    ushl     v1.4s, v1.4s, v30.4s
    ushl     v2.4s, v2.4s, v30.4s
    ushl     v4.4s, v4.4s, v30.4s
    ushl     v5.4s, v5.4s, v30.4s
    and      v1.16b, v1.16b, v31.16b
    and      v2.16b, v2.16b, v31.16b
    and      v4.16b, v4.16b, v31.16b
    and      v5.16b, v5.16b, v31.16b
    stp      q1, q2, [x0, #0]
    stp      q4, q5, [x0, #32]
    ret
TURKEY_ASM_END turkey_mldsa_polyt1_unpack_neon

TURKEY_ASM_FUNC turkey_mldsa_polyt0_pack_neon
    mov      w8, #4096
    dup      v31.4s, w8
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shuf_t0p_0)
    ldp      q28, q29, [x2, #0]
    mov      x3, #16

.Lt0p_loop:
    ldp      q4, q5, [x1, #0]
    ldp      q6, q7, [x1, #32]
    add      x1, x1, #64
    sub      v4.4s, v31.4s, v4.4s
    sub      v5.4s, v31.4s, v5.4s
    sub      v6.4s, v31.4s, v6.4s
    sub      v7.4s, v31.4s, v7.4s

    uzp1     v16.4s, v4.4s, v5.4s
    uzp2     v17.4s, v4.4s, v5.4s
    uzp1     v18.4s, v6.4s, v7.4s
    uzp2     v19.4s, v6.4s, v7.4s
    sli      v16.4s, v17.4s, #13
    sli      v18.4s, v19.4s, #13

    ushr     v20.2d, v16.2d, #32
    ushr     v21.2d, v18.2d, #32
    sli      v16.2d, v20.2d, #26
    sli      v18.2d, v21.2d, #26

    uzp1     v0.2d, v16.2d, v18.2d
    uzp2     v2.2d, v16.2d, v18.2d
    sli      v0.2d, v2.2d, #52
    ushr     v1.2d, v2.2d, #12

    tbl      v4.16b, {v0.16b, v1.16b}, v28.16b
    tbl      v5.16b, {v0.16b, v1.16b}, v29.16b
    str      q4, [x0, #0]
    str      q5, [x0, #10]
    add      x0, x0, #26
    subs     x3, x3, #1
    b.ne     .Lt0p_loop
    ret
TURKEY_ASM_END turkey_mldsa_polyt0_pack_neon

TURKEY_ASM_FUNC turkey_mldsa_polyt0_unpack_neon
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shuf_t0_unp_lo)
    ldp      q24, q25, [x2, #0]
    ldp      q26, q27, [x2, #32]
    TURKEY_ASM_ADR_LOCAL x2, TURKEY_ASM_LOCAL(shr_t0_lo)
    ldp      q28, q29, [x2, #0]
    mov      w8, #0x1FFF
    dup      v30.4s, w8
    mov      w8, #4096
    dup      v31.4s, w8
    mov      x3, #15

.Lt0u_loop:
    ldr      q0, [x1, #0]
    ldr      q3, [x1, #13]
    add      x1, x1, #26
    tbl      v1.16b, {v0.16b}, v24.16b
    tbl      v2.16b, {v0.16b}, v25.16b
    tbl      v4.16b, {v3.16b}, v24.16b
    tbl      v5.16b, {v3.16b}, v25.16b
    ushl     v1.4s, v1.4s, v28.4s
    ushl     v2.4s, v2.4s, v29.4s
    ushl     v4.4s, v4.4s, v28.4s
    ushl     v5.4s, v5.4s, v29.4s
    and      v1.16b, v1.16b, v30.16b
    and      v2.16b, v2.16b, v30.16b
    and      v4.16b, v4.16b, v30.16b
    and      v5.16b, v5.16b, v30.16b
    sub      v1.4s, v31.4s, v1.4s
    sub      v2.4s, v31.4s, v2.4s
    sub      v4.4s, v31.4s, v4.4s
    sub      v5.4s, v31.4s, v5.4s
    stp      q1, q2, [x0, #0]
    stp      q4, q5, [x0, #32]
    add      x0, x0, #64
    subs     x3, x3, #1
    b.ne     .Lt0u_loop

    ldr      q0, [x1, #0]
    ldr      q3, [x1, #10]
    tbl      v1.16b, {v0.16b}, v24.16b
    tbl      v2.16b, {v0.16b}, v25.16b
    tbl      v4.16b, {v3.16b}, v26.16b
    tbl      v5.16b, {v3.16b}, v27.16b
    ushl     v1.4s, v1.4s, v28.4s
    ushl     v2.4s, v2.4s, v29.4s
    ushl     v4.4s, v4.4s, v28.4s
    ushl     v5.4s, v5.4s, v29.4s
    and      v1.16b, v1.16b, v30.16b
    and      v2.16b, v2.16b, v30.16b
    and      v4.16b, v4.16b, v30.16b
    and      v5.16b, v5.16b, v30.16b
    sub      v1.4s, v31.4s, v1.4s
    sub      v2.4s, v31.4s, v2.4s
    sub      v4.4s, v31.4s, v4.4s
    sub      v5.4s, v31.4s, v5.4s
    stp      q1, q2, [x0, #0]
    stp      q4, q5, [x0, #32]
    ret
TURKEY_ASM_END turkey_mldsa_polyt0_unpack_neon

.macro LOAD_ETA2_32B dst_e, dst_o
    ldp      q0, q1, [x1, #0]
    ldp      q2, q3, [x1, #32]
    ldp      q4, q5, [x1, #64]
    ldp      q6, q7, [x1, #96]
    add      x1, x1, #128
    uzp1     v0.8h, v0.8h, v1.8h
    uzp1     v2.8h, v2.8h, v3.8h
    uzp1     v4.8h, v4.8h, v5.8h
    uzp1     v6.8h, v6.8h, v7.8h
    uzp1     v0.16b, v0.16b, v2.16b
    uzp1     v4.16b, v4.16b, v6.16b
    sub      v0.16b, v31.16b, v0.16b
    sub      v4.16b, v31.16b, v4.16b
    uzp1     \dst_e\().16b, v0.16b, v4.16b
    uzp2     \dst_o\().16b, v0.16b, v4.16b
.endm

TURKEY_ASM_FUNC turkey_mldsa_polyeta2_pack_neon
    movi     v31.16b, #2
    mov      x2, #2

.Le2p_loop:
    LOAD_ETA2_32B v16, v17
    LOAD_ETA2_32B v18, v19
    LOAD_ETA2_32B v20, v21
    LOAD_ETA2_32B v22, v23

    uzp1     v0.16b, v16.16b, v18.16b
    uzp2     v1.16b, v16.16b, v18.16b
    uzp1     v2.16b, v20.16b, v22.16b
    uzp2     v3.16b, v20.16b, v22.16b
    uzp1     v4.16b, v17.16b, v19.16b
    uzp2     v5.16b, v17.16b, v19.16b
    uzp1     v6.16b, v21.16b, v23.16b
    uzp2     v7.16b, v21.16b, v23.16b

    uzp1     v16.16b, v0.16b, v2.16b
    uzp2     v20.16b, v0.16b, v2.16b
    uzp1     v18.16b, v1.16b, v3.16b
    uzp2     v22.16b, v1.16b, v3.16b
    uzp1     v17.16b, v4.16b, v6.16b
    uzp2     v21.16b, v4.16b, v6.16b
    uzp1     v19.16b, v5.16b, v7.16b
    uzp2     v23.16b, v5.16b, v7.16b

    sli      v16.16b, v17.16b, #3
    sli      v16.16b, v18.16b, #6
    ushr     v17.16b, v18.16b, #2
    sli      v17.16b, v19.16b, #1
    sli      v17.16b, v20.16b, #4
    sli      v17.16b, v21.16b, #7
    ushr     v18.16b, v21.16b, #1
    sli      v18.16b, v22.16b, #2
    sli      v18.16b, v23.16b, #5

    st3      {v16.16b, v17.16b, v18.16b}, [x0], #48
    subs     x2, x2, #1
    b.ne     .Le2p_loop
    ret
TURKEY_ASM_END turkey_mldsa_polyeta2_pack_neon

.macro STORE_S8X32_TO_S32 s0, s1
    sxtl     v20.8h, \s0\().8b
    sxtl2    v21.8h, \s0\().16b
    sxtl     v22.8h, \s1\().8b
    sxtl2    v23.8h, \s1\().16b
    sxtl     v24.4s, v20.4h
    sxtl2    v25.4s, v20.8h
    sxtl     v26.4s, v21.4h
    sxtl2    v27.4s, v21.8h
    stp      q24, q25, [x0, #0]
    stp      q26, q27, [x0, #32]
    sxtl     v24.4s, v22.4h
    sxtl2    v25.4s, v22.8h
    sxtl     v26.4s, v23.4h
    sxtl2    v27.4s, v23.8h
    stp      q24, q25, [x0, #64]
    stp      q26, q27, [x0, #96]
    add      x0, x0, #128
.endm

TURKEY_ASM_FUNC turkey_mldsa_polyeta2_unpack_neon
    movi     v31.16b, #2
    movi     v30.16b, #7
    mov      x2, #2

.Le2u_loop:
    ld3      {v0.16b, v1.16b, v2.16b}, [x1], #48

    and      v16.16b, v0.16b, v30.16b
    ushr     v17.16b, v0.16b, #3
    and      v17.16b, v17.16b, v30.16b
    ushr     v18.16b, v0.16b, #6
    sli      v18.16b, v1.16b, #2
    and      v18.16b, v18.16b, v30.16b
    ushr     v19.16b, v1.16b, #1
    and      v19.16b, v19.16b, v30.16b
    ushr     v20.16b, v1.16b, #4
    and      v20.16b, v20.16b, v30.16b
    ushr     v21.16b, v1.16b, #7
    sli      v21.16b, v2.16b, #1
    and      v21.16b, v21.16b, v30.16b
    ushr     v22.16b, v2.16b, #2
    and      v22.16b, v22.16b, v30.16b
    ushr     v23.16b, v2.16b, #5

    sub      v16.16b, v31.16b, v16.16b
    sub      v17.16b, v31.16b, v17.16b
    sub      v18.16b, v31.16b, v18.16b
    sub      v19.16b, v31.16b, v19.16b
    sub      v20.16b, v31.16b, v20.16b
    sub      v21.16b, v31.16b, v21.16b
    sub      v22.16b, v31.16b, v22.16b
    sub      v23.16b, v31.16b, v23.16b

    zip1     v0.16b, v16.16b, v17.16b
    zip2     v1.16b, v16.16b, v17.16b
    zip1     v2.16b, v18.16b, v19.16b
    zip2     v3.16b, v18.16b, v19.16b
    zip1     v4.16b, v20.16b, v21.16b
    zip2     v5.16b, v20.16b, v21.16b
    zip1     v6.16b, v22.16b, v23.16b
    zip2     v7.16b, v22.16b, v23.16b

    zip1     v16.8h, v0.8h, v2.8h
    zip2     v17.8h, v0.8h, v2.8h
    zip1     v18.8h, v1.8h, v3.8h
    zip2     v19.8h, v1.8h, v3.8h
    zip1     v20.8h, v4.8h, v6.8h
    zip2     v21.8h, v4.8h, v6.8h
    zip1     v22.8h, v5.8h, v7.8h
    zip2     v23.8h, v5.8h, v7.8h

    zip1     v0.4s, v16.4s, v20.4s
    zip2     v1.4s, v16.4s, v20.4s
    zip1     v2.4s, v17.4s, v21.4s
    zip2     v3.4s, v17.4s, v21.4s
    zip1     v4.4s, v18.4s, v22.4s
    zip2     v5.4s, v18.4s, v22.4s
    zip1     v6.4s, v19.4s, v23.4s
    zip2     v7.4s, v19.4s, v23.4s

    STORE_S8X32_TO_S32 v0, v1
    STORE_S8X32_TO_S32 v2, v3
    STORE_S8X32_TO_S32 v4, v5
    STORE_S8X32_TO_S32 v6, v7

    subs     x2, x2, #1
    b.ne     .Le2u_loop
    ret
TURKEY_ASM_END turkey_mldsa_polyeta2_unpack_neon

TURKEY_ASM_FUNC turkey_mldsa_polyeta4_pack_neon
    movi     v31.16b, #4
    mov      x2, #8

.Le4p_loop:
    ldp      q0, q1, [x1, #0]
    ldp      q2, q3, [x1, #32]
    ldp      q4, q5, [x1, #64]
    ldp      q6, q7, [x1, #96]
    add      x1, x1, #128
    uzp1     v0.8h, v0.8h, v1.8h
    uzp1     v2.8h, v2.8h, v3.8h
    uzp1     v4.8h, v4.8h, v5.8h
    uzp1     v6.8h, v6.8h, v7.8h
    uzp1     v0.16b, v0.16b, v2.16b
    uzp1     v4.16b, v4.16b, v6.16b
    sub      v0.16b, v31.16b, v0.16b
    sub      v4.16b, v31.16b, v4.16b
    uzp1     v16.16b, v0.16b, v4.16b
    uzp2     v17.16b, v0.16b, v4.16b
    shl      v17.16b, v17.16b, #4
    orr      v16.16b, v16.16b, v17.16b
    str      q16, [x0], #16
    subs     x2, x2, #1
    b.ne     .Le4p_loop
    ret
TURKEY_ASM_END turkey_mldsa_polyeta4_pack_neon

/*
 * void turkey_mldsa_polyeta4_unpack_neon(int32_t r[256], const uint8_t in[128])
 * 32 B -> 64 coefficients per iteration.
 */
TURKEY_ASM_FUNC turkey_mldsa_polyeta4_unpack_neon
    movi     v31.4s, #4
    movi     v30.16b, #0x0F
    mov      x2, #4

.Le4u_loop:
    ldp      q0, q3, [x1], #32
    and      v1.16b,  v0.16b, v30.16b
    ushr     v2.16b,  v0.16b, #4
    and      v24.16b, v3.16b, v30.16b
    ushr     v25.16b, v3.16b, #4

    zip1     v4.16b,  v1.16b,  v2.16b
    zip2     v5.16b,  v1.16b,  v2.16b
    zip1     v26.16b, v24.16b, v25.16b
    zip2     v27.16b, v24.16b, v25.16b

    ushll    v6.8h,  v4.8b,   #0
    ushll2   v7.8h,  v4.16b,  #0
    ushll    v28.8h, v5.8b,   #0
    ushll2   v29.8h, v5.16b,  #0
    usubw    v16.4s, v31.4s,  v6.4h
    usubw2   v17.4s, v31.4s,  v6.8h
    usubw    v18.4s, v31.4s,  v7.4h
    usubw2   v19.4s, v31.4s,  v7.8h
    ushll    v6.8h,  v26.8b,  #0
    ushll2   v7.8h,  v26.16b, #0
    usubw    v20.4s, v31.4s,  v28.4h
    usubw2   v21.4s, v31.4s,  v28.8h
    stp      q16, q17, [x0, #0]
    usubw    v22.4s, v31.4s,  v29.4h
    usubw2   v23.4s, v31.4s,  v29.8h
    stp      q18, q19, [x0, #32]
    ushll    v28.8h, v27.8b,  #0
    ushll2   v29.8h, v27.16b, #0
    usubw    v16.4s, v31.4s,  v6.4h
    usubw2   v17.4s, v31.4s,  v6.8h
    stp      q20, q21, [x0, #64]
    usubw    v18.4s, v31.4s,  v7.4h
    usubw2   v19.4s, v31.4s,  v7.8h
    stp      q22, q23, [x0, #96]
    usubw    v20.4s, v31.4s,  v28.4h
    usubw2   v21.4s, v31.4s,  v28.8h
    stp      q16, q17, [x0, #128]
    usubw    v22.4s, v31.4s,  v29.4h
    usubw2   v23.4s, v31.4s,  v29.8h
    stp      q18, q19, [x0, #160]
    stp      q20, q21, [x0, #192]
    stp      q22, q23, [x0, #224]
    add      x0, x0, #256
    subs     x2, x2, #1
    b.ne     .Le4u_loop
    ret
TURKEY_ASM_END turkey_mldsa_polyeta4_unpack_neon
TURKEY_ASM_FUNC turkey_mldsa_rej_uniform_neon
    mov      x4, x0
    mov      x5, x1
    mov      x6, x2
    mov      x7, x3
    mov      w8, #0xE001
    movk     w8, #0x007F, lsl #16

    cmp      x5, #8
    b.lo     .Lreju_scalar_chk
    cmp      x7, #28
    b.lo     .Lreju_scalar_chk

    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(shuf_rej_u)
    ldr      q30, [x9]

.Lreju_loop16:
    cmp      x5, #16
    b.lo     .Lreju_loop8_chk
    cmp      x7, #52
    b.lo     .Lreju_loop8_chk
    ldr      q0, [x6, #0]
    ldr      q1, [x6, #12]
    ldr      q2, [x6, #24]
    ldr      q3, [x6, #36]
    tbl      v0.16b, {v0.16b}, v30.16b
    tbl      v1.16b, {v1.16b}, v30.16b
    tbl      v2.16b, {v2.16b}, v30.16b
    tbl      v3.16b, {v3.16b}, v30.16b
    bic      v0.4s, #0x80, lsl #16
    bic      v1.4s, #0x80, lsl #16
    bic      v2.4s, #0x80, lsl #16
    bic      v3.4s, #0x80, lsl #16
    umax     v4.4s, v0.4s, v1.4s
    umax     v5.4s, v2.4s, v3.4s
    umax     v4.4s, v4.4s, v5.4s
    umaxv    s4, v4.4s
    fmov     w9, s4
    cmp      w9, w8
    b.hs     .Lreju_rej16
    stp      q0, q1, [x4], #64
    stp      q2, q3, [x4, #-32]
    add      x6, x6, #48
    sub      x7, x7, #48
    sub      x5, x5, #16
    b        .Lreju_loop16

.Lreju_rej16:
    mov      x10, #16
.Lreju_rej16_scan:
    ldrb     w9,  [x6, #0]
    ldrb     w11, [x6, #1]
    ldrb     w12, [x6, #2]
    add      x6, x6, #3
    sub      x7, x7, #3
    and      w12, w12, #0x7F
    orr      w9, w9, w11, lsl #8
    orr      w9, w9, w12, lsl #16
    cmp      w9, w8
    b.hs     1f
    str      w9, [x4], #4
    subs     x5, x5, #1
    b.eq     .Lreju_ret
1:
    subs     x10, x10, #1
    b.ne     .Lreju_rej16_scan
    b        .Lreju_loop16

.Lreju_loop8_chk:
    cmp      x5, #8
    b.lo     .Lreju_scalar_chk
    cmp      x7, #28
    b.lo     .Lreju_scalar_chk
    ldr      q0, [x6, #0]
    ldr      q1, [x6, #12]
    tbl      v0.16b, {v0.16b}, v30.16b
    tbl      v1.16b, {v1.16b}, v30.16b
    bic      v0.4s, #0x80, lsl #16
    bic      v1.4s, #0x80, lsl #16
    umax     v4.4s, v0.4s, v1.4s
    umaxv    s4, v4.4s
    fmov     w9, s4
    cmp      w9, w8
    b.hs     .Lreju_scalar_chk
    stp      q0, q1, [x4], #32
    add      x6, x6, #24
    sub      x7, x7, #24
    sub      x5, x5, #8
    b        .Lreju_loop8_chk

.Lreju_scalar_chk:
    cbz      x5, .Lreju_ret
    cmp      x7, #3
    b.lo     .Lreju_ret
.Lreju_scalar_loop:
    ldrb     w9,  [x6, #0]
    ldrb     w11, [x6, #1]
    ldrb     w12, [x6, #2]
    add      x6, x6, #3
    sub      x7, x7, #3
    and      w12, w12, #0x7F
    orr      w9, w9, w11, lsl #8
    orr      w9, w9, w12, lsl #16
    cmp      w9, w8
    b.hs     2f
    str      w9, [x4], #4
    subs     x5, x5, #1
    b.eq     .Lreju_ret
2:
    cmp      x7, #3
    b.hs     .Lreju_scalar_loop

.Lreju_ret:
    sub      x0, x1, x5
    ret
TURKEY_ASM_END turkey_mldsa_rej_uniform_neon

TURKEY_ASM_FUNC turkey_mldsa_rej_eta2_neon
    mov      x4, x0
    mov      x5, x1
    mov      x6, x2
    mov      x7, x3

    cmp      x5, #16
    b.lo     .Le2_tail_chk
    cmp      x7, #8
    b.lo     .Le2_tail_chk

    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(rej_eta_tbl)
    ldp      q16, q17, [x9, #0]
    ldp      q18, q19, [x9, #32]
    ldp      q20, q21, [x9, #64]
    ldp      q22, q23, [x9, #96]
    ldp      q24, q25, [x9, #128]
    movi     v26.16b, #15
    movi     v27.16b, #0x0F

.Le2_loop32:
    cmp      x5, #32
    b.lo     .Le2_loop16_chk
    cmp      x7, #16
    b.lo     .Le2_loop16_chk
    ldr      q0, [x6], #16
    sub      x7, x7, #16

    and      v1.16b, v0.16b, v27.16b
    ushr     v2.16b, v0.16b, #4
    zip1     v0.16b, v1.16b, v2.16b
    zip2     v1.16b, v1.16b, v2.16b

    tbl      v2.16b, {v25.16b}, v0.16b
    tbl      v3.16b, {v25.16b}, v1.16b

    cmhi     v4.16b, v26.16b, v0.16b
    cmhi     v5.16b, v26.16b, v1.16b
    and      v4.16b, v4.16b, v20.16b
    and      v5.16b, v5.16b, v20.16b
    addp     v4.16b, v4.16b, v5.16b
    addp     v4.16b, v4.16b, v4.16b

    cnt      v5.8b, v4.8b
    addv     b6, v5.8b
    umov     w9, v6.b[0]
    shl      v5.8b, v5.8b, #2
    fmov     x8, d5

    tbl      v6.16b, {v4.16b}, v21.16b
    tbl      v7.16b, {v4.16b}, v22.16b
    mov      v28.16b, v23.16b
    mov      v29.16b, v23.16b
    sli      v28.16b, v6.16b, #2
    sli      v29.16b, v7.16b, #2
    tbl      v28.16b, {v16.16b, v17.16b, v18.16b, v19.16b}, v28.16b
    tbl      v29.16b, {v16.16b, v17.16b, v18.16b, v19.16b}, v29.16b
    orr      v28.16b, v28.16b, v24.16b
    orr      v29.16b, v29.16b, v24.16b
    tbl      v2.16b, {v2.16b}, v28.16b
    tbl      v3.16b, {v3.16b}, v29.16b

    sxtl     v0.8h,  v2.8b
    sxtl2    v1.8h,  v2.16b
    sxtl     v4.8h,  v3.8b
    sxtl2    v5.8h,  v3.16b
    sxtl     v28.4s, v0.4h
    sxtl2    v29.4s, v0.8h
    sxtl     v30.4s, v1.4h
    sxtl2    v31.4s, v1.8h
    str      q28, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q29, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q30, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q31, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8

    sxtl     v28.4s, v4.4h
    sxtl2    v29.4s, v4.8h
    sxtl     v30.4s, v5.4h
    sxtl2    v31.4s, v5.8h
    str      q28, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q29, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q30, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q31, [x4]
    add      x4, x4, x8

    sub      x5, x5, x9
    b        .Le2_loop32

.Le2_loop16_chk:
    cmp      x5, #16
    b.lo     .Le2_tail_chk
    cmp      x7, #8
    b.lo     .Le2_tail_chk
    ldr      d0, [x6], #8
    sub      x7, x7, #8
    and      v1.8b, v0.8b, v27.8b
    ushr     v2.8b, v0.8b, #4
    zip1     v0.16b, v1.16b, v2.16b
    tbl      v2.16b, {v25.16b}, v0.16b
    cmhi     v4.16b, v26.16b, v0.16b
    and      v4.16b, v4.16b, v20.16b
    addp     v4.16b, v4.16b, v4.16b
    addp     v4.16b, v4.16b, v4.16b
    cnt      v5.8b, v4.8b
    mov      w8, v5.s[0]
    fmov     s6, w8
    addv     b6, v6.8b
    umov     w9, v6.b[0]
    shl      v5.8b, v5.8b, #2
    fmov     w8, s5

    tbl      v6.16b, {v4.16b}, v21.16b
    mov      v28.16b, v23.16b
    sli      v28.16b, v6.16b, #2
    tbl      v28.16b, {v16.16b, v17.16b, v18.16b, v19.16b}, v28.16b
    orr      v28.16b, v28.16b, v24.16b
    tbl      v2.16b, {v2.16b}, v28.16b

    sxtl     v0.8h,  v2.8b
    sxtl2    v1.8h,  v2.16b
    sxtl     v28.4s, v0.4h
    sxtl2    v29.4s, v0.8h
    sxtl     v30.4s, v1.4h
    sxtl2    v31.4s, v1.8h
    str      q28, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      w8, w8, #8
    str      q29, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      w8, w8, #8
    str      q30, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      w8, w8, #8
    str      q31, [x4]
    add      x4, x4, x8
    sub      x5, x5, x9
    b        .Le2_loop16_chk

.Le2_tail_chk:
    cbz      x5, .Le2_ret
    cbz      x7, .Le2_ret
    mov      w14, #205
    mov      w15, #2
.Le2_tail_loop:
    ldrb     w8, [x6], #1
    sub      x7, x7, #1
    and      w9, w8, #0x0F
    lsr      w10, w8, #4

    mul      w11, w9, w14
    lsr      w11, w11, #10
    add      w11, w11, w11, lsl #2
    sub      w11, w9, w11
    sub      w11, w15, w11
    str      w11, [x4]
    cmp      w9, #15
    cset     x12, lo
    add      x4, x4, x12, lsl #2
    subs     x5, x5, x12
    b.eq     .Le2_ret

    mul      w11, w10, w14
    lsr      w11, w11, #10
    add      w11, w11, w11, lsl #2
    sub      w11, w10, w11
    sub      w11, w15, w11
    str      w11, [x4]
    cmp      w10, #15
    cset     x12, lo
    add      x4, x4, x12, lsl #2
    subs     x5, x5, x12
    b.eq     .Le2_ret
    cbnz     x7, .Le2_tail_loop

.Le2_ret:
    sub      x0, x1, x5
    ret
TURKEY_ASM_END turkey_mldsa_rej_eta2_neon

TURKEY_ASM_FUNC turkey_mldsa_rej_eta4_neon
    mov      x4, x0
    mov      x5, x1
    mov      x6, x2
    mov      x7, x3

    cmp      x5, #16
    b.lo     .Le4_tail_chk
    cmp      x7, #8
    b.lo     .Le4_tail_chk

    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(rej_eta_tbl)
    ldp      q16, q17, [x9, #0]
    ldp      q18, q19, [x9, #32]
    ldp      q20, q21, [x9, #64]
    ldp      q22, q23, [x9, #96]
    ldr      q24, [x9, #128]
    movi     v25.16b, #4
    movi     v26.16b, #9
    movi     v27.16b, #0x0F

.Le4_loop32:
    cmp      x5, #32
    b.lo     .Le4_loop16_chk
    cmp      x7, #16
    b.lo     .Le4_loop16_chk
    ldr      q0, [x6], #16
    sub      x7, x7, #16

    and      v1.16b, v0.16b, v27.16b
    ushr     v2.16b, v0.16b, #4
    zip1     v0.16b, v1.16b, v2.16b
    zip2     v1.16b, v1.16b, v2.16b

    sub      v2.16b, v25.16b, v0.16b
    sub      v3.16b, v25.16b, v1.16b

    cmhi     v4.16b, v26.16b, v0.16b
    cmhi     v5.16b, v26.16b, v1.16b
    and      v4.16b, v4.16b, v20.16b
    and      v5.16b, v5.16b, v20.16b
    addp     v4.16b, v4.16b, v5.16b
    addp     v4.16b, v4.16b, v4.16b

    cnt      v5.8b, v4.8b
    addv     b6, v5.8b
    umov     w9, v6.b[0]
    shl      v5.8b, v5.8b, #2
    fmov     x8, d5

    tbl      v6.16b, {v4.16b}, v21.16b
    tbl      v7.16b, {v4.16b}, v22.16b
    mov      v28.16b, v23.16b
    mov      v29.16b, v23.16b
    sli      v28.16b, v6.16b, #2
    sli      v29.16b, v7.16b, #2
    tbl      v28.16b, {v16.16b, v17.16b, v18.16b, v19.16b}, v28.16b
    tbl      v29.16b, {v16.16b, v17.16b, v18.16b, v19.16b}, v29.16b
    orr      v28.16b, v28.16b, v24.16b
    orr      v29.16b, v29.16b, v24.16b
    tbl      v2.16b, {v2.16b}, v28.16b
    tbl      v3.16b, {v3.16b}, v29.16b

    sxtl     v0.8h,  v2.8b
    sxtl2    v1.8h,  v2.16b
    sxtl     v4.8h,  v3.8b
    sxtl2    v5.8h,  v3.16b
    sxtl     v28.4s, v0.4h
    sxtl2    v29.4s, v0.8h
    sxtl     v30.4s, v1.4h
    sxtl2    v31.4s, v1.8h
    str      q28, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q29, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q30, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q31, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8

    sxtl     v28.4s, v4.4h
    sxtl2    v29.4s, v4.8h
    sxtl     v30.4s, v5.4h
    sxtl2    v31.4s, v5.8h
    str      q28, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q29, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q30, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      x8, x8, #8
    str      q31, [x4]
    add      x4, x4, x8

    sub      x5, x5, x9
    b        .Le4_loop32

.Le4_loop16_chk:
    cmp      x5, #16
    b.lo     .Le4_tail_chk
    cmp      x7, #8
    b.lo     .Le4_tail_chk
    ldr      d0, [x6], #8
    sub      x7, x7, #8
    and      v1.8b, v0.8b, v27.8b
    ushr     v2.8b, v0.8b, #4
    zip1     v0.16b, v1.16b, v2.16b
    sub      v2.16b, v25.16b, v0.16b
    cmhi     v4.16b, v26.16b, v0.16b
    and      v4.16b, v4.16b, v20.16b
    addp     v4.16b, v4.16b, v4.16b
    addp     v4.16b, v4.16b, v4.16b
    cnt      v5.8b, v4.8b
    mov      w8, v5.s[0]
    fmov     s6, w8
    addv     b6, v6.8b
    umov     w9, v6.b[0]
    shl      v5.8b, v5.8b, #2
    fmov     w8, s5

    tbl      v6.16b, {v4.16b}, v21.16b
    mov      v28.16b, v23.16b
    sli      v28.16b, v6.16b, #2
    tbl      v28.16b, {v16.16b, v17.16b, v18.16b, v19.16b}, v28.16b
    orr      v28.16b, v28.16b, v24.16b
    tbl      v2.16b, {v2.16b}, v28.16b

    sxtl     v0.8h,  v2.8b
    sxtl2    v1.8h,  v2.16b
    sxtl     v28.4s, v0.4h
    sxtl2    v29.4s, v0.8h
    sxtl     v30.4s, v1.4h
    sxtl2    v31.4s, v1.8h
    str      q28, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      w8, w8, #8
    str      q29, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      w8, w8, #8
    str      q30, [x4]
    and      x10, x8, #0xFF
    add      x4, x4, x10
    lsr      w8, w8, #8
    str      q31, [x4]
    add      x4, x4, x8
    sub      x5, x5, x9
    b        .Le4_loop16_chk

.Le4_tail_chk:
    cbz      x5, .Le4_ret
    cbz      x7, .Le4_ret
    mov      w15, #4
.Le4_tail_loop:
    ldrb     w8, [x6], #1
    sub      x7, x7, #1
    and      w9, w8, #0x0F
    lsr      w10, w8, #4

    sub      w11, w15, w9
    str      w11, [x4]
    cmp      w9, #9
    cset     x12, lo
    add      x4, x4, x12, lsl #2
    subs     x5, x5, x12
    b.eq     .Le4_ret

    sub      w11, w15, w10
    str      w11, [x4]
    cmp      w10, #9
    cset     x12, lo
    add      x4, x4, x12, lsl #2
    subs     x5, x5, x12
    b.eq     .Le4_ret
    cbnz     x7, .Le4_tail_loop

.Le4_ret:
    sub      x0, x1, x5
    ret
TURKEY_ASM_END turkey_mldsa_rej_eta4_neon

/*
 * void turkey_mldsa_invntt_keccak_neon(int32_t r[256], uint64_t kst[25])
 * Interleaves ML-DSA InvNTT (NEON v0..v31) with 24-round scalar Keccak-f[1600]
 * (GPR x0..x17, x19..x25), executing 2 Keccak rounds per InvNTT iteration.
 * Never touches x18; wipes local scratch [sp, #128..#159] before return.
 */
TURKEY_ASM_FUNC turkey_mldsa_invntt_keccak_neon
    hint     #25
    stp      x19, x20, [sp, #-160]!
    stp      x21, x22, [sp, #16]
    stp      x23, x24, [sp, #32]
    stp      x25, x26, [sp, #48]
    stp      x27, x28, [sp, #64]
    stp      x29, x30, [sp, #80]
    stp      d8,  d9,  [sp, #96]
    stp      d10, d11, [sp, #112]
    LOAD_VNEGQ v31, w8
    TURKEY_ASM_ADR_LOCAL x27, TURKEY_ASM_LOCAL(invntt_p1)
    str      x1,  [sp, #136]
    stp      x0,  x27, [sp, #144]
    mov      x30, x1
    ldp      x0,  x1,  [x30, #0]
    ldp      x2,  x3,  [x30, #16]
    ldp      x4,  x5,  [x30, #32]
    ldp      x6,  x7,  [x30, #48]
    ldp      x8,  x9,  [x30, #64]
    ldp      x10, x11, [x30, #80]
    ldp      x12, x13, [x30, #96]
    ldp      x14, x15, [x30, #112]
    ldp      x16, x17, [x30, #128]
    ldp      x19, x20, [x30, #144]
    ldp      x21, x22, [x30, #160]
    ldp      x23, x24, [x30, #176]
    ldr      x25, [x30, #192]
    /* Pass 1 iter 0 + Keccak rounds 0, 1 */
    ldp      x26, x27, [sp, #144]
    ld4      {v0.4s, v1.4s, v2.4s, v3.4s}, [x26], #64
    ld4      {v4.4s, v5.4s, v6.4s, v7.4s}, [x26], #64
    ldp      q16, q17, [x27, #0]
    ldp      q18, q19, [x27, #32]
    ldp      q20, q21, [x27, #128]
    ldp      q22, q23, [x27, #160]
    eor  x26, x5, x10
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x1, x6
    eor  x28, x2, x7
    eor  x29, x3, x8
    eor  x30, x4, x9
    eor  x26, x26, x15
    add      v0.4s, v0.4s, v1.4s
    eor  x27, x27, x11
    eor  x28, x28, x12
    eor  x29, x29, x13
    eor  x30, x30, x14
    eor  x26, x26, x21
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x16
    eor  x28, x28, x17
    eor  x29, x29, x19
    eor  x30, x30, x20
    eor  x26, x26, x0
    add      v2.4s, v2.4s, v3.4s
    eor  x27, x27, x22
    eor  x28, x28, x23
    eor  x29, x29, x24
    eor  x30, x30, x25
    str  x26, [sp, #128]
    mul      v1.4s, v8.4s, v16.4s
    eor  x26, x30, x27, ror #63
    eor  x0, x26, x0
    eor  x5, x26, x5
    eor  x10, x26, x10
    eor  x15, x26, x15
    eor  x21, x26, x21
    sqrdmulh v26.4s, v8.4s, v17.4s
    eor  x26, x27, x29, ror #63
    ldr  x27, [sp, #128]
    eor  x2, x26, x2
    eor  x7, x26, x7
    eor  x12, x26, x12
    sub      v10.4s, v4.4s, v5.4s
    eor  x17, x26, x17
    eor  x23, x26, x23
    eor  x26, x27, x28, ror #63
    eor  x29, x29, x27, ror #63
    eor  x30, x28, x30, ror #63
    add      v4.4s, v4.4s, v5.4s
    eor  x1, x26, x1
    eor  x4, x29, x4
    eor  x3, x30, x3
    eor  x6, x26, x6
    eor  x9, x29, x9
    mul      v3.4s, v9.4s, v18.4s
    eor  x8, x30, x8
    eor  x11, x26, x11
    eor  x14, x29, x14
    eor  x13, x30, x13
    eor  x16, x26, x16
    sqrdmulh v27.4s, v9.4s, v19.4s
    eor  x20, x29, x20
    eor  x19, x30, x19
    eor  x22, x26, x22
    eor  x25, x29, x25
    eor  x24, x30, x24
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x12, x6, ror #63
    sub      v11.4s, v6.4s, v7.4s
    bic  x27, x19, x12, ror #42
    add      v6.4s, v6.4s, v7.4s
    bic  x28, x25, x19, ror #57
    mla      v1.4s, v26.4s, v31.4s
    bic  x29, x0, x25, ror #50
    mul      v5.4s, v10.4s, v20.4s
    bic  x30, x6, x0, ror #44
    sqrdmulh v28.4s, v10.4s, v21.4s
    eor  x0, x26, x0, ror #43
    eor  x6, x27, x6, ror #41
    sub      v8.4s, v0.4s, v2.4s
    eor  x12, x28, x12, ror #35
    add      v0.4s, v0.4s, v2.4s
    eor  x19, x29, x19, ror #43
    mla      v3.4s, v27.4s, v31.4s
    eor  x25, x30, x25, ror #30
    mul      v7.4s, v11.4s, v22.4s
    movz x26, #0x1
    sqrdmulh v29.4s, v11.4s, v23.4s
    eor  x0, x0, x26, ror #43
    ldr      x27, [sp, #152]
    ldp      q16, q17, [x27, #192]
    bic  x26, x10, x9, ror #47
    sub      v9.4s, v1.4s, v3.4s
    bic  x27, x16, x10, ror #42
    add      v1.4s, v1.4s, v3.4s
    bic  x28, x23, x16, ror #16
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x3, x23, ror #31
    mul      v2.4s, v8.4s, v24.4s
    bic  x30, x9, x3, ror #56
    sqrdmulh v26.4s, v8.4s, v25.4s
    eor  x3, x26, x3, ror #39
    sub      v10.4s, v4.4s, v6.4s
    eor  x9, x27, x9, ror #25
    add      v4.4s, v4.4s, v6.4s
    eor  x10, x28, x10, ror #58
    mla      v7.4s, v29.4s, v31.4s
    eor  x16, x29, x16, ror #47
    mul      v3.4s, v9.4s, v24.4s
    eor  x23, x30, x23, ror #23
    bic  x26, x13, x7, ror #19
    sqrdmulh v27.4s, v9.4s, v25.4s
    bic  x27, x20, x13, ror #47
    sub      v11.4s, v5.4s, v7.4s
    bic  x28, x21, x20, ror #10
    add      v5.4s, v5.4s, v7.4s
    bic  x29, x1, x21, ror #47
    mla      v2.4s, v26.4s, v31.4s
    bic  x30, x7, x1, ror #5
    mul      v6.4s, v10.4s, v16.4s
    eor  x1, x26, x1, ror #24
    sqrdmulh v28.4s, v10.4s, v17.4s
    eor  x7, x27, x7, ror #2
    mla      v3.4s, v27.4s, v31.4s
    eor  x13, x28, x13, ror #57
    mul      v7.4s, v11.4s, v16.4s
    eor  x20, x29, x20, ror #57
    sqrdmulh v29.4s, v11.4s, v17.4s
    eor  x21, x30, x21, ror #52
    bic  x26, x11, x5, ror #38
    trn1     v18.4s, v0.4s, v1.4s
    bic  x27, x17, x11, ror #5
    trn2     v19.4s, v0.4s, v1.4s
    bic  x28, x24, x17, ror #41
    trn1     v20.4s, v2.4s, v3.4s
    bic  x29, x4, x24, ror #35
    trn2     v21.4s, v2.4s, v3.4s
    bic  x30, x5, x4, ror #9
    eor  x4, x26, x4, ror #47
    trn1     v0.2d,  v18.2d, v20.2d
    eor  x5, x27, x5, ror #43
    trn1     v1.2d,  v19.2d, v21.2d
    eor  x11, x28, x11, ror #46
    trn2     v2.2d,  v18.2d, v20.2d
    eor  x17, x29, x17, ror #12
    trn2     v3.2d,  v19.2d, v21.2d
    eor  x24, x30, x24, ror #44
    ldr      x27, [sp, #152]
    ldp      q22, q23, [x27, #96]
    bic  x26, x14, x8, ror #48
    sub      v8.4s, v0.4s, v1.4s
    bic  x27, x15, x14, ror #2
    bic  x28, x22, x15, ror #25
    bic  x29, x2, x22, ror #60
    add      v0.4s, v0.4s, v1.4s
    bic  x30, x8, x2, ror #57
    eor  x2, x26, x2, ror #41
    eor  x8, x27, x8, ror #50
    mla      v6.4s, v28.4s, v31.4s
    eor  x14, x28, x14, ror #27
    eor  x15, x29, x15, ror #21
    eor  x22, x30, x22, ror #53
    eor  x26, x3, x1, ror #42
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x6, x9, ror #40
    eor  x28, x12, x10, ror #17
    eor  x29, x19, x16, ror #36
    eor  x30, x25, x23, ror #24
    add      v2.4s, v2.4s, v3.4s
    eor  x26, x26, x4, ror #57
    eor  x27, x27, x7, ror #13
    eor  x28, x28, x13, ror #60
    eor  x29, x29, x20, ror #63
    mla      v7.4s, v29.4s, v31.4s
    eor  x30, x30, x21, ror #38
    eor  x26, x26, x2, ror #28
    eor  x27, x27, x5, ror #6
    eor  x28, x28, x11, ror #22
    mul      v1.4s, v8.4s, v22.s[0]
    eor  x29, x29, x17, ror #37
    eor  x30, x30, x24, ror #8
    eor  x26, x26, x0, ror #24
    eor  x27, x27, x8, ror #44
    sqrdmulh v26.4s, v8.4s, v23.s[0]
    eor  x28, x28, x14, ror #12
    eor  x29, x29, x15, ror #2
    eor  x30, x30, x22, ror #53
    str  x26, [sp, #128]
    trn1     v18.4s, v4.4s, v5.4s
    eor  x26, x30, x27, ror #22
    eor  x0, x26, x0, ror #1
    eor  x3, x26, x3, ror #41
    eor  x1, x26, x1, ror #19
    trn2     v19.4s, v4.4s, v5.4s
    eor  x4, x26, x4, ror #34
    eor  x2, x26, x2, ror #5
    eor  x26, x27, x29, ror #20
    ldr  x27, [sp, #128]
    trn1     v20.4s, v6.4s, v7.4s
    eor  x12, x26, x12, ror #7
    eor  x10, x26, x10, ror #24
    eor  x13, x26, x13, ror #3
    eor  x11, x26, x11, ror #29
    trn2     v21.4s, v6.4s, v7.4s
    eor  x14, x26, x14, ror #19
    eor  x26, x27, x28, ror #52
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #33
    trn1     v4.2d,  v18.2d, v20.2d
    eor  x6, x26, x6, ror #46
    eor  x25, x29, x25, ror #20
    eor  x19, x30, x19, ror #14
    eor  x9, x26, x9, ror #22
    trn1     v5.2d,  v19.2d, v21.2d
    eor  x23, x29, x23, ror #44
    eor  x16, x30, x16, ror #50
    eor  x7, x26, x7, ror #59
    eor  x21, x29, x21, ror #58
    trn2     v6.2d,  v18.2d, v20.2d
    eor  x20, x30, x20, ror #13
    eor  x5, x26, x5, ror #52
    eor  x24, x29, x24, ror #28
    eor  x17, x30, x17, ror #51
    trn2     v7.2d,  v19.2d, v21.2d
    eor  x8, x26, x8, ror #26
    eor  x22, x29, x22, ror #9
    eor  x15, x30, x15, ror #16
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #224]
    bic  x26, x13, x9, ror #17
    sub      v10.4s, v4.4s, v5.4s
    bic  x27, x17, x13, ror #35
    add      v4.4s, v4.4s, v5.4s
    bic  x28, x22, x17, ror #43
    mul      v3.4s, v9.4s, v22.s[1]
    bic  x29, x0, x22, ror #30
    bic  x30, x9, x0, ror #3
    sqrdmulh v27.4s, v9.4s, v23.s[1]
    eor  x0, x26, x0, ror #20
    sub      v11.4s, v6.4s, v7.4s
    eor  x9, x27, x9, ror #52
    add      v6.4s, v6.4s, v7.4s
    eor  x13, x28, x13, ror #14
    eor  x17, x29, x17, ror #9
    mla      v1.4s, v26.4s, v31.4s
    eor  x22, x30, x22, ror #33
    mul      v5.4s, v10.4s, v24.s[0]
    movz x26, #0x8082
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x0, x0, x26
    bic  x26, x1, x23, ror #27
    sub      v8.4s, v0.4s, v2.4s
    bic  x27, x5, x1, ror #1
    add      v0.4s, v0.4s, v2.4s
    bic  x28, x14, x5, ror #34
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x19, x14, ror #24
    bic  x30, x23, x19, ror #42
    mul      v7.4s, v11.4s, v24.s[1]
    eor  x19, x26, x19, ror #5
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x23, x27, x23, ror #28
    eor  x1, x28, x1, ror #35
    sub      v9.4s, v1.4s, v3.4s
    eor  x5, x29, x5, ror #58
    add      v1.4s, v1.4s, v3.4s
    eor  x14, x30, x14, ror #2
    bic  x26, x20, x10, ror #12
    mla      v5.4s, v28.4s, v31.4s
    bic  x27, x24, x20, ror #33
    mul      v2.4s, v8.4s, v22.s[2]
    bic  x28, x2, x24, ror #54
    sqrdmulh v26.4s, v8.4s, v23.s[2]
    bic  x29, x6, x2, ror #6
    bic  x30, x10, x6, ror #23
    srshr    v16.4s, v0.4s, #23
    eor  x6, x26, x6, ror #35
    sub      v10.4s, v4.4s, v6.4s
    eor  x10, x27, x10, ror #45
    eor  x20, x28, x20, ror #23
    add      v4.4s, v4.4s, v6.4s
    eor  x24, x29, x24, ror #60
    mla      v7.4s, v29.4s, v31.4s
    eor  x2, x30, x2, ror #29
    bic  x26, x7, x3, ror #61
    mul      v3.4s, v9.4s, v22.s[2]
    bic  x27, x11, x7, ror #23
    sqrdmulh v27.4s, v9.4s, v23.s[2]
    bic  x28, x15, x11, ror #34
    sub      v11.4s, v5.4s, v7.4s
    bic  x29, x25, x15, ror #21
    bic  x30, x3, x25, ror #53
    add      v5.4s, v5.4s, v7.4s
    eor  x25, x26, x25, ror #50
    mla      v2.4s, v26.4s, v31.4s
    eor  x3, x27, x3, ror #20
    eor  x7, x28, x7, ror #57
    mul      v6.4s, v10.4s, v24.s[2]
    eor  x11, x29, x11, ror #55
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x15, x30, x15, ror #10
    bic  x26, x21, x16, ror #34
    mla      v0.4s, v16.4s, v31.4s
    bic  x27, x4, x21, ror #46
    srshr    v17.4s, v4.4s, #23
    bic  x28, x8, x4, ror #48
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x12, x8, ror #14
    mul      v7.4s, v11.4s, v24.s[2]
    bic  x30, x16, x12, ror #50
    eor  x12, x26, x12, ror #20
    sqrdmulh v29.4s, v11.4s, v25.s[2]
    eor  x16, x27, x16, ror #16
    mla      v6.4s, v28.4s, v31.4s
    eor  x21, x28, x21, ror #30
    mla      v4.4s, v17.4s, v31.4s
    eor  x4, x29, x4, ror #62
    mla      v7.4s, v29.4s, v31.4s
    eor  x8, x30, x8
    ldp      x26, x27, [sp, #144]
    stp      q0, q1, [x26, #0]
    stp      q2, q3, [x26, #32]
    stp      q4, q5, [x26, #64]
    stp      q6, q7, [x26, #96]
    add      x26, x26, #128
    add      x27, x27, #256
    stp      x26, x27, [sp, #144]
    /* Pass 1 iter 1 + Keccak rounds 2, 3 */
    ldp      x26, x27, [sp, #144]
    ld4      {v0.4s, v1.4s, v2.4s, v3.4s}, [x26], #64
    ld4      {v4.4s, v5.4s, v6.4s, v7.4s}, [x26], #64
    ldp      q16, q17, [x27, #0]
    ldp      q18, q19, [x27, #32]
    ldp      q20, q21, [x27, #128]
    ldp      q22, q23, [x27, #160]
    eor  x26, x19, x6, ror #8
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x9, x23, ror #51
    eor  x28, x13, x1, ror #60
    eor  x29, x17, x5, ror #2
    eor  x30, x22, x14, ror #27
    eor  x26, x26, x25, ror #34
    add      v0.4s, v0.4s, v1.4s
    eor  x27, x27, x10, ror #27
    eor  x28, x28, x20, ror #16
    eor  x29, x29, x24, ror #40
    eor  x30, x30, x2, ror #20
    eor  x26, x26, x12, ror #8
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x3, ror #63
    eor  x28, x28, x7, ror #8
    eor  x29, x29, x11, ror #17
    eor  x30, x30, x15, ror #31
    eor  x26, x26, x0, ror #47
    add      v2.4s, v2.4s, v3.4s
    eor  x27, x27, x16, ror #14
    eor  x28, x28, x21, ror #9
    eor  x29, x29, x4, ror #25
    eor  x30, x30, x8, ror #42
    str  x26, [sp, #128]
    mul      v1.4s, v8.4s, v16.4s
    eor  x26, x30, x27, ror #11
    eor  x0, x26, x0, ror #47
    eor  x19, x26, x19
    eor  x6, x26, x6, ror #8
    eor  x25, x26, x25, ror #34
    eor  x12, x26, x12, ror #8
    sqrdmulh v26.4s, v8.4s, v17.4s
    eor  x26, x27, x29, ror #54
    ldr  x27, [sp, #128]
    eor  x13, x26, x13, ror #21
    eor  x1, x26, x1, ror #17
    eor  x20, x26, x20, ror #37
    sub      v10.4s, v4.4s, v5.4s
    eor  x7, x26, x7, ror #29
    eor  x21, x26, x21, ror #30
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    add      v4.4s, v4.4s, v5.4s
    eor  x9, x26, x9, ror #12
    eor  x22, x29, x22, ror #61
    eor  x17, x30, x17, ror #34
    eor  x23, x26, x23, ror #63
    eor  x14, x29, x14, ror #24
    mul      v3.4s, v9.4s, v18.4s
    eor  x5, x30, x5, ror #36
    eor  x10, x26, x10, ror #39
    eor  x2, x29, x2, ror #17
    eor  x24, x30, x24, ror #10
    eor  x3, x26, x3, ror #11
    sqrdmulh v27.4s, v9.4s, v19.4s
    eor  x15, x29, x15, ror #28
    eor  x11, x30, x11, ror #51
    eor  x16, x26, x16, ror #26
    eor  x8, x29, x8, ror #39
    eor  x4, x30, x4, ror #59
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x20, x23, ror #51
    sub      v11.4s, v6.4s, v7.4s
    bic  x27, x11, x20, ror #21
    add      v6.4s, v6.4s, v7.4s
    bic  x28, x8, x11, ror #23
    mla      v1.4s, v26.4s, v31.4s
    bic  x29, x0, x8, ror #53
    mul      v5.4s, v10.4s, v20.4s
    bic  x30, x23, x0, ror #44
    eor  x0, x26, x0, ror #31
    sqrdmulh v28.4s, v10.4s, v21.4s
    eor  x23, x27, x23, ror #8
    sub      v8.4s, v0.4s, v2.4s
    eor  x20, x28, x20, ror #44
    add      v0.4s, v0.4s, v2.4s
    eor  x11, x29, x11, ror #12
    eor  x8, x30, x8, ror #33
    mla      v3.4s, v27.4s, v31.4s
    movz x26, #0x808a
    mul      v7.4s, v11.4s, v22.4s
    movk x26, #0x8000, lsl #48
    sqrdmulh v29.4s, v11.4s, v23.4s
    eor  x0, x0, x26, ror #14
    ldr      x27, [sp, #152]
    ldp      q16, q17, [x27, #192]
    bic  x26, x6, x14, ror #50
    sub      v9.4s, v1.4s, v3.4s
    bic  x27, x3, x6, ror #42
    add      v1.4s, v1.4s, v3.4s
    bic  x28, x21, x3, ror #4
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x17, x21, ror #10
    mul      v2.4s, v8.4s, v24.4s
    bic  x30, x14, x17, ror #22
    sqrdmulh v26.4s, v8.4s, v25.4s
    eor  x17, x26, x17, ror #8
    sub      v10.4s, v4.4s, v6.4s
    eor  x14, x27, x14, ror #28
    add      v4.4s, v4.4s, v6.4s
    eor  x6, x28, x6, ror #46
    mla      v7.4s, v29.4s, v31.4s
    eor  x3, x29, x3, ror #14
    mul      v3.4s, v9.4s, v24.4s
    eor  x21, x30, x21, ror #32
    bic  x26, x24, x1, ror #62
    sqrdmulh v27.4s, v9.4s, v25.4s
    bic  x27, x15, x24, ror #13
    sub      v11.4s, v5.4s, v7.4s
    bic  x28, x12, x15, ror #13
    add      v5.4s, v5.4s, v7.4s
    bic  x29, x9, x12, ror #47
    mla      v2.4s, v26.4s, v31.4s
    bic  x30, x1, x9, ror #57
    mul      v6.4s, v10.4s, v16.4s
    eor  x9, x26, x9, ror #55
    sqrdmulh v28.4s, v10.4s, v17.4s
    eor  x1, x27, x1, ror #11
    mla      v3.4s, v27.4s, v31.4s
    eor  x24, x28, x24, ror #26
    mul      v7.4s, v11.4s, v16.4s
    eor  x15, x29, x15, ror #60
    sqrdmulh v29.4s, v11.4s, v17.4s
    eor  x12, x30, x12, ror #40
    bic  x26, x10, x19, ror #38
    trn1     v18.4s, v0.4s, v1.4s
    bic  x27, x7, x10, ror #57
    trn2     v19.4s, v0.4s, v1.4s
    bic  x28, x4, x7, ror #20
    trn1     v20.4s, v2.4s, v3.4s
    bic  x29, x22, x4, ror #1
    trn2     v21.4s, v2.4s, v3.4s
    bic  x30, x19, x22, ror #12
    eor  x22, x26, x22, ror #50
    trn1     v0.2d,  v18.2d, v20.2d
    eor  x19, x27, x19, ror #31
    trn1     v1.2d,  v19.2d, v21.2d
    eor  x10, x28, x10, ror #13
    trn2     v2.2d,  v18.2d, v20.2d
    eor  x7, x29, x7, ror #21
    trn2     v3.2d,  v19.2d, v21.2d
    eor  x4, x30, x4, ror #13
    ldr      x27, [sp, #152]
    ldp      q22, q23, [x27, #96]
    bic  x26, x2, x5, ror #14
    sub      v8.4s, v0.4s, v1.4s
    bic  x27, x25, x2, ror #5
    bic  x28, x16, x25, ror #25
    bic  x29, x13, x16, ror #48
    add      v0.4s, v0.4s, v1.4s
    bic  x30, x5, x13, ror #36
    eor  x13, x26, x13, ror #50
    eor  x5, x27, x5, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x2, x28, x2, ror #30
    eor  x25, x29, x25, ror #9
    eor  x16, x30, x16, ror #20
    eor  x26, x17, x9, ror #11
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x23, x14, ror #7
    eor  x28, x20, x6, ror #26
    eor  x29, x11, x3, ror #5
    eor  x30, x8, x21, ror #27
    add      v2.4s, v2.4s, v3.4s
    eor  x26, x26, x22, ror #57
    eor  x27, x27, x1, ror #47
    eor  x28, x28, x24, ror #57
    eor  x29, x29, x15, ror #63
    mla      v7.4s, v29.4s, v31.4s
    eor  x30, x30, x12, ror #50
    eor  x26, x26, x13, ror #31
    eor  x27, x27, x19, ror #49
    eor  x28, x28, x10, ror #52
    mul      v1.4s, v8.4s, v22.s[0]
    eor  x29, x29, x7, ror #40
    eor  x30, x30, x4, ror #8
    eor  x26, x26, x0, ror #36
    eor  x27, x27, x5, ror #11
    sqrdmulh v26.4s, v8.4s, v23.s[0]
    eor  x28, x28, x2, ror #9
    eor  x29, x29, x25, ror #14
    eor  x30, x30, x16, ror #22
    str  x26, [sp, #128]
    trn1     v18.4s, v4.4s, v5.4s
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #13
    eor  x17, x26, x17, ror #41
    eor  x9, x26, x9, ror #52
    trn2     v19.4s, v4.4s, v5.4s
    eor  x22, x26, x22, ror #34
    eor  x13, x26, x13, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    trn1     v20.4s, v6.4s, v7.4s
    eor  x20, x26, x20, ror #41
    eor  x6, x26, x6, ror #3
    eor  x24, x26, x24, ror #34
    eor  x10, x26, x10, ror #29
    trn2     v21.4s, v6.4s, v7.4s
    eor  x2, x26, x2, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    trn1     v4.2d,  v18.2d, v20.2d
    eor  x23, x26, x23, ror #15
    eor  x8, x29, x8, ror #20
    eor  x11, x30, x11, ror #11
    eor  x14, x26, x14, ror #22
    trn1     v5.2d,  v19.2d, v21.2d
    eor  x21, x29, x21, ror #47
    eor  x3, x30, x3, ror #16
    eor  x1, x26, x1, ror #62
    eor  x12, x29, x12, ror #6
    trn2     v6.2d,  v18.2d, v20.2d
    eor  x15, x30, x15, ror #10
    eor  x19, x26, x19
    eor  x4, x29, x4, ror #28
    eor  x7, x30, x7, ror #51
    trn2     v7.2d,  v19.2d, v21.2d
    eor  x5, x26, x5, ror #26
    eor  x16, x29, x16, ror #42
    eor  x25, x30, x25, ror #25
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #224]
    bic  x26, x24, x14, ror #48
    sub      v10.4s, v4.4s, v5.4s
    bic  x27, x7, x24, ror #1
    add      v4.4s, v4.4s, v5.4s
    bic  x28, x16, x7, ror #46
    mul      v3.4s, v9.4s, v22.s[1]
    bic  x29, x0, x16, ror #30
    bic  x30, x14, x0, ror #3
    sqrdmulh v27.4s, v9.4s, v23.s[1]
    eor  x0, x26, x0, ror #51
    sub      v11.4s, v6.4s, v7.4s
    eor  x14, x27, x14, ror #49
    eor  x24, x28, x24, ror #47
    add      v6.4s, v6.4s, v7.4s
    eor  x7, x29, x7, ror #12
    mla      v1.4s, v26.4s, v31.4s
    eor  x16, x30, x16, ror #33
    mul      v5.4s, v10.4s, v24.s[0]
    movz x26, #0x8000
    movk x26, #0x8000, lsl #16
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    movk x26, #0x8000, lsl #48
    sub      v8.4s, v0.4s, v2.4s
    eor  x0, x0, x26, ror #14
    bic  x26, x9, x21, ror #27
    add      v0.4s, v0.4s, v2.4s
    bic  x27, x19, x9, ror #1
    mla      v3.4s, v27.4s, v31.4s
    bic  x28, x2, x19, ror #1
    mul      v7.4s, v11.4s, v24.s[1]
    bic  x29, x11, x2, ror #54
    bic  x30, x21, x11, ror #45
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x11, x26, x11, ror #8
    sub      v9.4s, v1.4s, v3.4s
    eor  x21, x27, x21, ror #28
    eor  x9, x28, x9, ror #2
    add      v1.4s, v1.4s, v3.4s
    eor  x19, x29, x19, ror #55
    mla      v5.4s, v28.4s, v31.4s
    eor  x2, x30, x2, ror #35
    bic  x26, x15, x6, ror #42
    mul      v2.4s, v8.4s, v22.s[2]
    bic  x27, x4, x15, ror #36
    sqrdmulh v26.4s, v8.4s, v23.s[2]
    bic  x28, x13, x4, ror #54
    srshr    v16.4s, v0.4s, #23
    bic  x29, x23, x13, ror #6
    bic  x30, x6, x23, ror #54
    sub      v10.4s, v4.4s, v6.4s
    eor  x23, x26, x23, ror #32
    add      v4.4s, v4.4s, v6.4s
    eor  x6, x27, x6, ror #14
    eor  x15, x28, x15, ror #26
    mla      v7.4s, v29.4s, v31.4s
    eor  x4, x29, x4, ror #60
    mul      v3.4s, v9.4s, v22.s[2]
    eor  x13, x30, x13, ror #60
    bic  x26, x1, x17, ror #61
    sqrdmulh v27.4s, v9.4s, v23.s[2]
    bic  x27, x10, x1, ror #54
    sub      v11.4s, v5.4s, v7.4s
    bic  x28, x25, x10
    add      v5.4s, v5.4s, v7.4s
    bic  x29, x8, x25, ror #24
    bic  x30, x17, x8, ror #53
    mla      v2.4s, v26.4s, v31.4s
    eor  x8, x26, x8, ror #50
    mul      v6.4s, v10.4s, v24.s[2]
    eor  x17, x27, x17, ror #51
    eor  x1, x28, x1, ror #54
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x10, x29, x10, ror #24
    mla      v0.4s, v16.4s, v31.4s
    eor  x25, x30, x25, ror #13
    bic  x26, x12, x3, ror #37
    srshr    v17.4s, v4.4s, #23
    bic  x27, x22, x12, ror #46
    mla      v3.4s, v27.4s, v31.4s
    bic  x28, x5, x22, ror #48
    mul      v7.4s, v11.4s, v24.s[2]
    bic  x29, x20, x5, ror #45
    bic  x30, x3, x20, ror #16
    sqrdmulh v29.4s, v11.4s, v25.s[2]
    eor  x20, x26, x20, ror #53
    mla      v6.4s, v28.4s, v31.4s
    eor  x3, x27, x3, ror #19
    eor  x12, x28, x12, ror #30
    mla      v4.4s, v17.4s, v31.4s
    eor  x22, x29, x22, ror #29
    mla      v7.4s, v29.4s, v31.4s
    eor  x5, x30, x5, ror #61
    ldp      x26, x27, [sp, #144]
    stp      q0, q1, [x26, #0]
    stp      q2, q3, [x26, #32]
    stp      q4, q5, [x26, #64]
    stp      q6, q7, [x26, #96]
    add      x26, x26, #128
    add      x27, x27, #256
    stp      x26, x27, [sp, #144]
    /* Pass 1 iter 2 + Keccak rounds 4, 5 */
    ldp      x26, x27, [sp, #144]
    ld4      {v0.4s, v1.4s, v2.4s, v3.4s}, [x26], #64
    ld4      {v4.4s, v5.4s, v6.4s, v7.4s}, [x26], #64
    ldp      q16, q17, [x27, #0]
    ldp      q18, q19, [x27, #32]
    ldp      q20, q21, [x27, #128]
    ldp      q22, q23, [x27, #160]
    eor  x26, x11, x23, ror #11
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x14, x21, ror #48
    eor  x28, x24, x9, ror #29
    eor  x29, x7, x19, ror #5
    eor  x30, x16, x2, ror #27
    eor  x26, x26, x8, ror #34
    add      v0.4s, v0.4s, v1.4s
    eor  x27, x27, x6, ror #24
    eor  x28, x28, x15, ror #16
    eor  x29, x29, x4, ror #40
    eor  x30, x30, x13, ror #53
    eor  x26, x26, x20, ror #8
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x17, ror #29
    eor  x28, x28, x1, ror #11
    eor  x29, x29, x10, ror #17
    eor  x30, x30, x25, ror #31
    eor  x26, x26, x0, ror #16
    add      v2.4s, v2.4s, v3.4s
    eor  x27, x27, x3, ror #11
    eor  x28, x28, x12, ror #9
    eor  x29, x29, x22, ror #58
    eor  x30, x30, x5, ror #45
    str  x26, [sp, #128]
    mul      v1.4s, v8.4s, v16.4s
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x11, x26, x11
    eor  x23, x26, x23, ror #11
    eor  x8, x26, x8, ror #34
    eor  x20, x26, x20, ror #8
    sqrdmulh v26.4s, v8.4s, v17.4s
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    eor  x24, x26, x24, ror #18
    eor  x9, x26, x9, ror #47
    eor  x15, x26, x15, ror #34
    sub      v10.4s, v4.4s, v5.4s
    eor  x1, x26, x1, ror #29
    eor  x12, x26, x12, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    add      v4.4s, v4.4s, v5.4s
    eor  x14, x26, x14, ror #15
    eor  x16, x29, x16, ror #61
    eor  x7, x30, x7, ror #34
    eor  x21, x26, x21, ror #63
    eor  x2, x29, x2, ror #24
    mul      v3.4s, v9.4s, v18.4s
    eor  x19, x30, x19, ror #39
    eor  x6, x26, x6, ror #39
    eor  x13, x29, x13, ror #50
    eor  x4, x30, x4, ror #10
    eor  x17, x26, x17, ror #44
    sqrdmulh v27.4s, v9.4s, v19.4s
    eor  x25, x29, x25, ror #28
    eor  x10, x30, x10, ror #51
    eor  x3, x26, x3, ror #26
    eor  x5, x29, x5, ror #42
    eor  x22, x30, x22, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x15, x21, ror #48
    sub      v11.4s, v6.4s, v7.4s
    bic  x27, x10, x15, ror #24
    add      v6.4s, v6.4s, v7.4s
    bic  x28, x5, x10, ror #23
    mla      v1.4s, v26.4s, v31.4s
    bic  x29, x0, x5, ror #53
    mul      v5.4s, v10.4s, v20.4s
    bic  x30, x21, x0, ror #44
    sqrdmulh v28.4s, v10.4s, v21.4s
    eor  x0, x26, x0, ror #28
    eor  x21, x27, x21, ror #8
    sub      v8.4s, v0.4s, v2.4s
    eor  x15, x28, x15, ror #47
    add      v0.4s, v0.4s, v2.4s
    eor  x10, x29, x10, ror #12
    mla      v3.4s, v27.4s, v31.4s
    eor  x5, x30, x5, ror #33
    mul      v7.4s, v11.4s, v22.4s
    movz x26, #0x808b
    sqrdmulh v29.4s, v11.4s, v23.4s
    eor  x0, x0, x26, ror #58
    ldr      x27, [sp, #152]
    ldp      q16, q17, [x27, #192]
    bic  x26, x23, x2, ror #50
    sub      v9.4s, v1.4s, v3.4s
    bic  x27, x17, x23, ror #42
    add      v1.4s, v1.4s, v3.4s
    bic  x28, x12, x17, ror #1
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x7, x12, ror #13
    mul      v2.4s, v8.4s, v24.4s
    bic  x30, x2, x7, ror #22
    sqrdmulh v26.4s, v8.4s, v25.4s
    eor  x7, x26, x7, ror #8
    sub      v10.4s, v4.4s, v6.4s
    eor  x2, x27, x2, ror #28
    add      v4.4s, v4.4s, v6.4s
    eor  x23, x28, x23, ror #43
    mla      v7.4s, v29.4s, v31.4s
    eor  x17, x29, x17, ror #14
    mul      v3.4s, v9.4s, v24.4s
    eor  x12, x30, x12, ror #35
    bic  x26, x4, x9, ror #1
    sqrdmulh v27.4s, v9.4s, v25.4s
    bic  x27, x25, x4, ror #13
    sub      v11.4s, v5.4s, v7.4s
    bic  x28, x20, x25, ror #13
    add      v5.4s, v5.4s, v7.4s
    bic  x29, x14, x20, ror #47
    mla      v2.4s, v26.4s, v31.4s
    bic  x30, x9, x14, ror #54
    mul      v6.4s, v10.4s, v16.4s
    eor  x14, x26, x14, ror #55
    sqrdmulh v28.4s, v10.4s, v17.4s
    eor  x9, x27, x9, ror #14
    mla      v3.4s, v27.4s, v31.4s
    eor  x4, x28, x4, ror #26
    mul      v7.4s, v11.4s, v16.4s
    eor  x25, x29, x25, ror #60
    sqrdmulh v29.4s, v11.4s, v17.4s
    eor  x20, x30, x20, ror #37
    bic  x26, x6, x11, ror #38
    trn1     v18.4s, v0.4s, v1.4s
    bic  x27, x1, x6, ror #54
    trn2     v19.4s, v0.4s, v1.4s
    bic  x28, x22, x1, ror #23
    trn1     v20.4s, v2.4s, v3.4s
    bic  x29, x16, x22, ror #1
    trn2     v21.4s, v2.4s, v3.4s
    bic  x30, x11, x16, ror #12
    eor  x16, x26, x16, ror #50
    trn1     v0.2d,  v18.2d, v20.2d
    eor  x11, x27, x11, ror #28
    trn1     v1.2d,  v19.2d, v21.2d
    eor  x6, x28, x6, ror #13
    trn2     v2.2d,  v18.2d, v20.2d
    eor  x1, x29, x1, ror #24
    trn2     v3.2d,  v19.2d, v21.2d
    eor  x22, x30, x22, ror #13
    ldr      x27, [sp, #152]
    ldp      q22, q23, [x27, #96]
    bic  x26, x13, x19, ror #14
    sub      v8.4s, v0.4s, v1.4s
    bic  x27, x8, x13, ror #5
    bic  x28, x3, x8, ror #25
    bic  x29, x24, x3, ror #45
    add      v0.4s, v0.4s, v1.4s
    bic  x30, x19, x24, ror #39
    eor  x24, x26, x24, ror #53
    eor  x19, x27, x19, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x13, x28, x13, ror #30
    eor  x8, x29, x8, ror #6
    eor  x3, x30, x3, ror #20
    eor  x26, x7, x14, ror #11
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x21, x2, ror #7
    eor  x28, x15, x23, ror #29
    eor  x29, x10, x17, ror #5
    eor  x30, x5, x12, ror #27
    add      v2.4s, v2.4s, v3.4s
    eor  x26, x26, x16, ror #57
    eor  x27, x27, x9, ror #47
    eor  x28, x28, x4, ror #57
    eor  x29, x29, x25, ror #63
    mla      v7.4s, v29.4s, v31.4s
    eor  x30, x30, x20, ror #53
    eor  x26, x26, x24, ror #31
    eor  x27, x27, x11, ror #52
    eor  x28, x28, x6, ror #52
    mul      v1.4s, v8.4s, v22.s[0]
    eor  x29, x29, x1, ror #40
    eor  x30, x30, x22, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x19, ror #11
    sqrdmulh v26.4s, v8.4s, v23.s[0]
    eor  x28, x28, x13, ror #9
    eor  x29, x29, x8, ror #17
    eor  x30, x30, x3, ror #22
    str  x26, [sp, #128]
    trn1     v18.4s, v4.4s, v5.4s
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x7, x26, x7, ror #41
    eor  x14, x26, x14, ror #52
    trn2     v19.4s, v4.4s, v5.4s
    eor  x16, x26, x16, ror #34
    eor  x24, x26, x24, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    trn1     v20.4s, v6.4s, v7.4s
    eor  x15, x26, x15, ror #41
    eor  x23, x26, x23, ror #6
    eor  x4, x26, x4, ror #34
    eor  x6, x26, x6, ror #29
    trn2     v21.4s, v6.4s, v7.4s
    eor  x13, x26, x13, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    trn1     v4.2d,  v18.2d, v20.2d
    eor  x21, x26, x21, ror #15
    eor  x5, x29, x5, ror #20
    eor  x10, x30, x10, ror #11
    eor  x2, x26, x2, ror #22
    trn1     v5.2d,  v19.2d, v21.2d
    eor  x12, x29, x12, ror #47
    eor  x17, x30, x17, ror #16
    eor  x9, x26, x9, ror #62
    eor  x20, x29, x20, ror #9
    trn2     v6.2d,  v18.2d, v20.2d
    eor  x25, x30, x25, ror #10
    eor  x11, x26, x11, ror #3
    eor  x22, x29, x22, ror #28
    eor  x1, x30, x1, ror #51
    trn2     v7.2d,  v19.2d, v21.2d
    eor  x19, x26, x19, ror #26
    eor  x3, x29, x3, ror #42
    eor  x8, x30, x8, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #224]
    bic  x26, x4, x2, ror #48
    sub      v10.4s, v4.4s, v5.4s
    bic  x27, x1, x4, ror #1
    add      v4.4s, v4.4s, v5.4s
    bic  x28, x3, x1, ror #46
    mul      v3.4s, v9.4s, v22.s[1]
    bic  x29, x0, x3, ror #30
    bic  x30, x2, x0, ror #3
    sqrdmulh v27.4s, v9.4s, v23.s[1]
    eor  x0, x26, x0, ror #51
    sub      v11.4s, v6.4s, v7.4s
    eor  x2, x27, x2, ror #49
    eor  x4, x28, x4, ror #47
    add      v6.4s, v6.4s, v7.4s
    eor  x1, x29, x1, ror #12
    mla      v1.4s, v26.4s, v31.4s
    eor  x3, x30, x3, ror #33
    movz x26, #0x1
    mul      v5.4s, v10.4s, v24.s[0]
    movk x26, #0x8000, lsl #16
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x0, x0, x26, ror #61
    bic  x26, x14, x12, ror #27
    sub      v8.4s, v0.4s, v2.4s
    bic  x27, x11, x14, ror #1
    add      v0.4s, v0.4s, v2.4s
    bic  x28, x13, x11, ror #1
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x10, x13, ror #54
    bic  x30, x12, x10, ror #45
    mul      v7.4s, v11.4s, v24.s[1]
    eor  x10, x26, x10, ror #8
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x12, x27, x12, ror #28
    eor  x14, x28, x14, ror #2
    sub      v9.4s, v1.4s, v3.4s
    eor  x11, x29, x11, ror #55
    add      v1.4s, v1.4s, v3.4s
    eor  x13, x30, x13, ror #35
    bic  x26, x25, x23, ror #42
    mla      v5.4s, v28.4s, v31.4s
    bic  x27, x22, x25, ror #36
    mul      v2.4s, v8.4s, v22.s[2]
    bic  x28, x24, x22, ror #54
    sqrdmulh v26.4s, v8.4s, v23.s[2]
    bic  x29, x21, x24, ror #6
    bic  x30, x23, x21, ror #54
    srshr    v16.4s, v0.4s, #23
    eor  x21, x26, x21, ror #32
    sub      v10.4s, v4.4s, v6.4s
    eor  x23, x27, x23, ror #14
    eor  x25, x28, x25, ror #26
    add      v4.4s, v4.4s, v6.4s
    eor  x22, x29, x22, ror #60
    mla      v7.4s, v29.4s, v31.4s
    eor  x24, x30, x24, ror #60
    bic  x26, x9, x7, ror #61
    mul      v3.4s, v9.4s, v22.s[2]
    bic  x27, x6, x9, ror #54
    sqrdmulh v27.4s, v9.4s, v23.s[2]
    bic  x28, x8, x6
    sub      v11.4s, v5.4s, v7.4s
    bic  x29, x5, x8, ror #24
    bic  x30, x7, x5, ror #53
    add      v5.4s, v5.4s, v7.4s
    eor  x5, x26, x5, ror #50
    mla      v2.4s, v26.4s, v31.4s
    eor  x7, x27, x7, ror #51
    eor  x9, x28, x9, ror #54
    mul      v6.4s, v10.4s, v24.s[2]
    eor  x6, x29, x6, ror #24
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x8, x30, x8, ror #13
    bic  x26, x20, x17, ror #37
    mla      v0.4s, v16.4s, v31.4s
    bic  x27, x16, x20, ror #46
    srshr    v17.4s, v4.4s, #23
    bic  x28, x19, x16, ror #48
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x15, x19, ror #45
    mul      v7.4s, v11.4s, v24.s[2]
    bic  x30, x17, x15, ror #16
    eor  x15, x26, x15, ror #53
    sqrdmulh v29.4s, v11.4s, v25.s[2]
    eor  x17, x27, x17, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x20, x28, x20, ror #30
    mla      v4.4s, v17.4s, v31.4s
    eor  x16, x29, x16, ror #29
    mla      v7.4s, v29.4s, v31.4s
    eor  x19, x30, x19, ror #61
    ldp      x26, x27, [sp, #144]
    stp      q0, q1, [x26, #0]
    stp      q2, q3, [x26, #32]
    stp      q4, q5, [x26, #64]
    stp      q6, q7, [x26, #96]
    add      x26, x26, #128
    add      x27, x27, #256
    stp      x26, x27, [sp, #144]
    /* Pass 1 iter 3 + Keccak rounds 6, 7 */
    ldp      x26, x27, [sp, #144]
    ld4      {v0.4s, v1.4s, v2.4s, v3.4s}, [x26], #64
    ld4      {v4.4s, v5.4s, v6.4s, v7.4s}, [x26], #64
    ldp      q16, q17, [x27, #0]
    ldp      q18, q19, [x27, #32]
    ldp      q20, q21, [x27, #128]
    ldp      q22, q23, [x27, #160]
    eor  x26, x10, x21, ror #11
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x2, x12, ror #48
    eor  x28, x4, x14, ror #29
    eor  x29, x1, x11, ror #5
    eor  x30, x3, x13, ror #27
    eor  x26, x26, x5, ror #34
    add      v0.4s, v0.4s, v1.4s
    eor  x27, x27, x23, ror #24
    eor  x28, x28, x25, ror #16
    eor  x29, x29, x22, ror #40
    eor  x30, x30, x24, ror #53
    eor  x26, x26, x15, ror #8
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x7, ror #29
    eor  x28, x28, x9, ror #11
    eor  x29, x29, x6, ror #17
    eor  x30, x30, x8, ror #31
    eor  x26, x26, x0, ror #16
    add      v2.4s, v2.4s, v3.4s
    eor  x27, x27, x17, ror #11
    eor  x28, x28, x20, ror #9
    eor  x29, x29, x16, ror #58
    eor  x30, x30, x19, ror #45
    str  x26, [sp, #128]
    mul      v1.4s, v8.4s, v16.4s
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x10, x26, x10
    eor  x21, x26, x21, ror #11
    eor  x5, x26, x5, ror #34
    eor  x15, x26, x15, ror #8
    sqrdmulh v26.4s, v8.4s, v17.4s
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    eor  x4, x26, x4, ror #18
    eor  x14, x26, x14, ror #47
    eor  x25, x26, x25, ror #34
    sub      v10.4s, v4.4s, v5.4s
    eor  x9, x26, x9, ror #29
    eor  x20, x26, x20, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    add      v4.4s, v4.4s, v5.4s
    eor  x2, x26, x2, ror #15
    eor  x3, x29, x3, ror #61
    eor  x1, x30, x1, ror #34
    eor  x12, x26, x12, ror #63
    eor  x13, x29, x13, ror #24
    mul      v3.4s, v9.4s, v18.4s
    eor  x11, x30, x11, ror #39
    eor  x23, x26, x23, ror #39
    eor  x24, x29, x24, ror #50
    eor  x22, x30, x22, ror #10
    eor  x7, x26, x7, ror #44
    sqrdmulh v27.4s, v9.4s, v19.4s
    eor  x8, x29, x8, ror #28
    eor  x6, x30, x6, ror #51
    eor  x17, x26, x17, ror #26
    eor  x19, x29, x19, ror #42
    eor  x16, x30, x16, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x25, x12, ror #48
    sub      v11.4s, v6.4s, v7.4s
    bic  x27, x6, x25, ror #24
    add      v6.4s, v6.4s, v7.4s
    bic  x28, x19, x6, ror #23
    mla      v1.4s, v26.4s, v31.4s
    bic  x29, x0, x19, ror #53
    bic  x30, x12, x0, ror #44
    mul      v5.4s, v10.4s, v20.4s
    eor  x0, x26, x0, ror #28
    sqrdmulh v28.4s, v10.4s, v21.4s
    eor  x12, x27, x12, ror #8
    eor  x25, x28, x25, ror #47
    sub      v8.4s, v0.4s, v2.4s
    eor  x6, x29, x6, ror #12
    add      v0.4s, v0.4s, v2.4s
    eor  x19, x30, x19, ror #33
    mla      v3.4s, v27.4s, v31.4s
    movz x26, #0x8081
    movk x26, #0x8000, lsl #16
    mul      v7.4s, v11.4s, v22.4s
    movk x26, #0x8000, lsl #48
    sqrdmulh v29.4s, v11.4s, v23.4s
    eor  x0, x0, x26, ror #41
    ldr      x27, [sp, #152]
    ldp      q16, q17, [x27, #192]
    bic  x26, x21, x13, ror #50
    sub      v9.4s, v1.4s, v3.4s
    bic  x27, x7, x21, ror #42
    add      v1.4s, v1.4s, v3.4s
    bic  x28, x20, x7, ror #1
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x1, x20, ror #13
    mul      v2.4s, v8.4s, v24.4s
    bic  x30, x13, x1, ror #22
    sqrdmulh v26.4s, v8.4s, v25.4s
    eor  x1, x26, x1, ror #8
    sub      v10.4s, v4.4s, v6.4s
    eor  x13, x27, x13, ror #28
    add      v4.4s, v4.4s, v6.4s
    eor  x21, x28, x21, ror #43
    mla      v7.4s, v29.4s, v31.4s
    eor  x7, x29, x7, ror #14
    mul      v3.4s, v9.4s, v24.4s
    eor  x20, x30, x20, ror #35
    bic  x26, x22, x14, ror #1
    sqrdmulh v27.4s, v9.4s, v25.4s
    bic  x27, x8, x22, ror #13
    sub      v11.4s, v5.4s, v7.4s
    bic  x28, x15, x8, ror #13
    add      v5.4s, v5.4s, v7.4s
    bic  x29, x2, x15, ror #47
    mla      v2.4s, v26.4s, v31.4s
    bic  x30, x14, x2, ror #54
    mul      v6.4s, v10.4s, v16.4s
    eor  x2, x26, x2, ror #55
    sqrdmulh v28.4s, v10.4s, v17.4s
    eor  x14, x27, x14, ror #14
    mla      v3.4s, v27.4s, v31.4s
    eor  x22, x28, x22, ror #26
    mul      v7.4s, v11.4s, v16.4s
    eor  x8, x29, x8, ror #60
    sqrdmulh v29.4s, v11.4s, v17.4s
    eor  x15, x30, x15, ror #37
    bic  x26, x23, x10, ror #38
    trn1     v18.4s, v0.4s, v1.4s
    bic  x27, x9, x23, ror #54
    trn2     v19.4s, v0.4s, v1.4s
    bic  x28, x16, x9, ror #23
    trn1     v20.4s, v2.4s, v3.4s
    bic  x29, x3, x16, ror #1
    trn2     v21.4s, v2.4s, v3.4s
    bic  x30, x10, x3, ror #12
    eor  x3, x26, x3, ror #50
    trn1     v0.2d,  v18.2d, v20.2d
    eor  x10, x27, x10, ror #28
    trn1     v1.2d,  v19.2d, v21.2d
    eor  x23, x28, x23, ror #13
    trn2     v2.2d,  v18.2d, v20.2d
    eor  x9, x29, x9, ror #24
    trn2     v3.2d,  v19.2d, v21.2d
    eor  x16, x30, x16, ror #13
    ldr      x27, [sp, #152]
    ldp      q22, q23, [x27, #96]
    bic  x26, x24, x11, ror #14
    sub      v8.4s, v0.4s, v1.4s
    bic  x27, x5, x24, ror #5
    bic  x28, x17, x5, ror #25
    bic  x29, x4, x17, ror #45
    add      v0.4s, v0.4s, v1.4s
    bic  x30, x11, x4, ror #39
    eor  x4, x26, x4, ror #53
    eor  x11, x27, x11, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x24, x28, x24, ror #30
    eor  x5, x29, x5, ror #6
    eor  x17, x30, x17, ror #20
    eor  x26, x1, x2, ror #11
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x12, x13, ror #7
    eor  x28, x25, x21, ror #29
    eor  x29, x6, x7, ror #5
    eor  x30, x19, x20, ror #27
    add      v2.4s, v2.4s, v3.4s
    eor  x26, x26, x3, ror #57
    eor  x27, x27, x14, ror #47
    eor  x28, x28, x22, ror #57
    eor  x29, x29, x8, ror #63
    mla      v7.4s, v29.4s, v31.4s
    eor  x30, x30, x15, ror #53
    eor  x26, x26, x4, ror #31
    eor  x27, x27, x10, ror #52
    eor  x28, x28, x23, ror #52
    mul      v1.4s, v8.4s, v22.s[0]
    eor  x29, x29, x9, ror #40
    eor  x30, x30, x16, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x11, ror #11
    sqrdmulh v26.4s, v8.4s, v23.s[0]
    eor  x28, x28, x24, ror #9
    eor  x29, x29, x5, ror #17
    eor  x30, x30, x17, ror #22
    str  x26, [sp, #128]
    trn1     v18.4s, v4.4s, v5.4s
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x1, x26, x1, ror #41
    eor  x2, x26, x2, ror #52
    trn2     v19.4s, v4.4s, v5.4s
    eor  x3, x26, x3, ror #34
    eor  x4, x26, x4, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    trn1     v20.4s, v6.4s, v7.4s
    eor  x25, x26, x25, ror #41
    eor  x21, x26, x21, ror #6
    eor  x22, x26, x22, ror #34
    eor  x23, x26, x23, ror #29
    trn2     v21.4s, v6.4s, v7.4s
    eor  x24, x26, x24, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    trn1     v4.2d,  v18.2d, v20.2d
    eor  x12, x26, x12, ror #15
    eor  x19, x29, x19, ror #20
    eor  x6, x30, x6, ror #11
    eor  x13, x26, x13, ror #22
    trn1     v5.2d,  v19.2d, v21.2d
    eor  x20, x29, x20, ror #47
    eor  x7, x30, x7, ror #16
    eor  x14, x26, x14, ror #62
    eor  x15, x29, x15, ror #9
    trn2     v6.2d,  v18.2d, v20.2d
    eor  x8, x30, x8, ror #10
    eor  x10, x26, x10, ror #3
    eor  x16, x29, x16, ror #28
    eor  x9, x30, x9, ror #51
    trn2     v7.2d,  v19.2d, v21.2d
    eor  x11, x26, x11, ror #26
    eor  x17, x29, x17, ror #42
    eor  x5, x30, x5, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #224]
    bic  x26, x22, x13, ror #48
    sub      v10.4s, v4.4s, v5.4s
    bic  x27, x9, x22, ror #1
    add      v4.4s, v4.4s, v5.4s
    bic  x28, x17, x9, ror #46
    mul      v3.4s, v9.4s, v22.s[1]
    bic  x29, x0, x17, ror #30
    bic  x30, x13, x0, ror #3
    sqrdmulh v27.4s, v9.4s, v23.s[1]
    eor  x0, x26, x0, ror #51
    sub      v11.4s, v6.4s, v7.4s
    eor  x13, x27, x13, ror #49
    eor  x22, x28, x22, ror #47
    add      v6.4s, v6.4s, v7.4s
    eor  x9, x29, x9, ror #12
    mla      v1.4s, v26.4s, v31.4s
    eor  x17, x30, x17, ror #33
    movz x26, #0x8009
    mul      v5.4s, v10.4s, v24.s[0]
    movk x26, #0x8000, lsl #48
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x0, x0, x26, ror #44
    bic  x26, x2, x20, ror #27
    sub      v8.4s, v0.4s, v2.4s
    bic  x27, x10, x2, ror #1
    add      v0.4s, v0.4s, v2.4s
    bic  x28, x24, x10, ror #1
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x6, x24, ror #54
    bic  x30, x20, x6, ror #45
    mul      v7.4s, v11.4s, v24.s[1]
    eor  x6, x26, x6, ror #8
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x20, x27, x20, ror #28
    eor  x2, x28, x2, ror #2
    sub      v9.4s, v1.4s, v3.4s
    eor  x10, x29, x10, ror #55
    add      v1.4s, v1.4s, v3.4s
    eor  x24, x30, x24, ror #35
    bic  x26, x8, x21, ror #42
    mla      v5.4s, v28.4s, v31.4s
    bic  x27, x16, x8, ror #36
    mul      v2.4s, v8.4s, v22.s[2]
    bic  x28, x4, x16, ror #54
    sqrdmulh v26.4s, v8.4s, v23.s[2]
    bic  x29, x12, x4, ror #6
    bic  x30, x21, x12, ror #54
    srshr    v16.4s, v0.4s, #23
    eor  x12, x26, x12, ror #32
    sub      v10.4s, v4.4s, v6.4s
    eor  x21, x27, x21, ror #14
    eor  x8, x28, x8, ror #26
    add      v4.4s, v4.4s, v6.4s
    eor  x16, x29, x16, ror #60
    mla      v7.4s, v29.4s, v31.4s
    eor  x4, x30, x4, ror #60
    bic  x26, x14, x1, ror #61
    mul      v3.4s, v9.4s, v22.s[2]
    bic  x27, x23, x14, ror #54
    sqrdmulh v27.4s, v9.4s, v23.s[2]
    bic  x28, x5, x23
    sub      v11.4s, v5.4s, v7.4s
    bic  x29, x19, x5, ror #24
    bic  x30, x1, x19, ror #53
    add      v5.4s, v5.4s, v7.4s
    eor  x19, x26, x19, ror #50
    mla      v2.4s, v26.4s, v31.4s
    eor  x1, x27, x1, ror #51
    eor  x14, x28, x14, ror #54
    mul      v6.4s, v10.4s, v24.s[2]
    eor  x23, x29, x23, ror #24
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x5, x30, x5, ror #13
    bic  x26, x15, x7, ror #37
    mla      v0.4s, v16.4s, v31.4s
    bic  x27, x3, x15, ror #46
    srshr    v17.4s, v4.4s, #23
    bic  x28, x11, x3, ror #48
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x25, x11, ror #45
    mul      v7.4s, v11.4s, v24.s[2]
    bic  x30, x7, x25, ror #16
    eor  x25, x26, x25, ror #53
    sqrdmulh v29.4s, v11.4s, v25.s[2]
    eor  x7, x27, x7, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x15, x28, x15, ror #30
    mla      v4.4s, v17.4s, v31.4s
    eor  x3, x29, x3, ror #29
    mla      v7.4s, v29.4s, v31.4s
    eor  x11, x30, x11, ror #61
    ldp      x26, x27, [sp, #144]
    stp      q0, q1, [x26, #0]
    stp      q2, q3, [x26, #32]
    stp      q4, q5, [x26, #64]
    stp      q6, q7, [x26, #96]
    add      x26, x26, #128
    add      x27, x27, #256
    stp      x26, x27, [sp, #144]
    /* Pass 1 iter 4 + Keccak rounds 8, 9 */
    ldp      x26, x27, [sp, #144]
    ld4      {v0.4s, v1.4s, v2.4s, v3.4s}, [x26], #64
    ld4      {v4.4s, v5.4s, v6.4s, v7.4s}, [x26], #64
    ldp      q16, q17, [x27, #0]
    ldp      q18, q19, [x27, #32]
    ldp      q20, q21, [x27, #128]
    ldp      q22, q23, [x27, #160]
    eor  x26, x6, x12, ror #11
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x13, x20, ror #48
    eor  x28, x22, x2, ror #29
    eor  x29, x9, x10, ror #5
    eor  x30, x17, x24, ror #27
    eor  x26, x26, x19, ror #34
    add      v0.4s, v0.4s, v1.4s
    eor  x27, x27, x21, ror #24
    eor  x28, x28, x8, ror #16
    eor  x29, x29, x16, ror #40
    eor  x30, x30, x4, ror #53
    eor  x26, x26, x25, ror #8
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x1, ror #29
    eor  x28, x28, x14, ror #11
    eor  x29, x29, x23, ror #17
    eor  x30, x30, x5, ror #31
    eor  x26, x26, x0, ror #16
    add      v2.4s, v2.4s, v3.4s
    eor  x27, x27, x7, ror #11
    eor  x28, x28, x15, ror #9
    eor  x29, x29, x3, ror #58
    eor  x30, x30, x11, ror #45
    str  x26, [sp, #128]
    mul      v1.4s, v8.4s, v16.4s
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x6, x26, x6
    eor  x12, x26, x12, ror #11
    eor  x19, x26, x19, ror #34
    eor  x25, x26, x25, ror #8
    sqrdmulh v26.4s, v8.4s, v17.4s
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    eor  x22, x26, x22, ror #18
    eor  x2, x26, x2, ror #47
    eor  x8, x26, x8, ror #34
    sub      v10.4s, v4.4s, v5.4s
    eor  x14, x26, x14, ror #29
    eor  x15, x26, x15, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    add      v4.4s, v4.4s, v5.4s
    eor  x13, x26, x13, ror #15
    eor  x17, x29, x17, ror #61
    eor  x9, x30, x9, ror #34
    eor  x20, x26, x20, ror #63
    eor  x24, x29, x24, ror #24
    mul      v3.4s, v9.4s, v18.4s
    eor  x10, x30, x10, ror #39
    eor  x21, x26, x21, ror #39
    eor  x4, x29, x4, ror #50
    eor  x16, x30, x16, ror #10
    eor  x1, x26, x1, ror #44
    sqrdmulh v27.4s, v9.4s, v19.4s
    eor  x5, x29, x5, ror #28
    eor  x23, x30, x23, ror #51
    eor  x7, x26, x7, ror #26
    eor  x11, x29, x11, ror #42
    eor  x3, x30, x3, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x8, x20, ror #48
    sub      v11.4s, v6.4s, v7.4s
    bic  x27, x23, x8, ror #24
    add      v6.4s, v6.4s, v7.4s
    bic  x28, x11, x23, ror #23
    mla      v1.4s, v26.4s, v31.4s
    bic  x29, x0, x11, ror #53
    mul      v5.4s, v10.4s, v20.4s
    bic  x30, x20, x0, ror #44
    sqrdmulh v28.4s, v10.4s, v21.4s
    eor  x0, x26, x0, ror #28
    eor  x20, x27, x20, ror #8
    sub      v8.4s, v0.4s, v2.4s
    eor  x8, x28, x8, ror #47
    add      v0.4s, v0.4s, v2.4s
    eor  x23, x29, x23, ror #12
    mla      v3.4s, v27.4s, v31.4s
    eor  x11, x30, x11, ror #33
    mul      v7.4s, v11.4s, v22.4s
    movz x26, #0x8a
    sqrdmulh v29.4s, v11.4s, v23.4s
    eor  x0, x0, x26, ror #24
    ldr      x27, [sp, #152]
    ldp      q16, q17, [x27, #192]
    bic  x26, x12, x24, ror #50
    sub      v9.4s, v1.4s, v3.4s
    bic  x27, x1, x12, ror #42
    add      v1.4s, v1.4s, v3.4s
    bic  x28, x15, x1, ror #1
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x9, x15, ror #13
    mul      v2.4s, v8.4s, v24.4s
    bic  x30, x24, x9, ror #22
    sqrdmulh v26.4s, v8.4s, v25.4s
    eor  x9, x26, x9, ror #8
    sub      v10.4s, v4.4s, v6.4s
    eor  x24, x27, x24, ror #28
    add      v4.4s, v4.4s, v6.4s
    eor  x12, x28, x12, ror #43
    mla      v7.4s, v29.4s, v31.4s
    eor  x1, x29, x1, ror #14
    mul      v3.4s, v9.4s, v24.4s
    eor  x15, x30, x15, ror #35
    bic  x26, x16, x2, ror #1
    sqrdmulh v27.4s, v9.4s, v25.4s
    bic  x27, x5, x16, ror #13
    sub      v11.4s, v5.4s, v7.4s
    bic  x28, x25, x5, ror #13
    add      v5.4s, v5.4s, v7.4s
    bic  x29, x13, x25, ror #47
    mla      v2.4s, v26.4s, v31.4s
    bic  x30, x2, x13, ror #54
    mul      v6.4s, v10.4s, v16.4s
    eor  x13, x26, x13, ror #55
    sqrdmulh v28.4s, v10.4s, v17.4s
    eor  x2, x27, x2, ror #14
    mla      v3.4s, v27.4s, v31.4s
    eor  x16, x28, x16, ror #26
    mul      v7.4s, v11.4s, v16.4s
    eor  x5, x29, x5, ror #60
    sqrdmulh v29.4s, v11.4s, v17.4s
    eor  x25, x30, x25, ror #37
    bic  x26, x21, x6, ror #38
    trn1     v18.4s, v0.4s, v1.4s
    bic  x27, x14, x21, ror #54
    trn2     v19.4s, v0.4s, v1.4s
    bic  x28, x3, x14, ror #23
    trn1     v20.4s, v2.4s, v3.4s
    bic  x29, x17, x3, ror #1
    trn2     v21.4s, v2.4s, v3.4s
    bic  x30, x6, x17, ror #12
    eor  x17, x26, x17, ror #50
    trn1     v0.2d,  v18.2d, v20.2d
    eor  x6, x27, x6, ror #28
    trn1     v1.2d,  v19.2d, v21.2d
    eor  x21, x28, x21, ror #13
    trn2     v2.2d,  v18.2d, v20.2d
    eor  x14, x29, x14, ror #24
    trn2     v3.2d,  v19.2d, v21.2d
    eor  x3, x30, x3, ror #13
    ldr      x27, [sp, #152]
    ldp      q22, q23, [x27, #96]
    bic  x26, x4, x10, ror #14
    sub      v8.4s, v0.4s, v1.4s
    bic  x27, x19, x4, ror #5
    bic  x28, x7, x19, ror #25
    bic  x29, x22, x7, ror #45
    add      v0.4s, v0.4s, v1.4s
    bic  x30, x10, x22, ror #39
    eor  x22, x26, x22, ror #53
    eor  x10, x27, x10, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x4, x28, x4, ror #30
    eor  x19, x29, x19, ror #6
    eor  x7, x30, x7, ror #20
    eor  x26, x9, x13, ror #11
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x20, x24, ror #7
    eor  x28, x8, x12, ror #29
    eor  x29, x23, x1, ror #5
    eor  x30, x11, x15, ror #27
    add      v2.4s, v2.4s, v3.4s
    eor  x26, x26, x17, ror #57
    eor  x27, x27, x2, ror #47
    eor  x28, x28, x16, ror #57
    eor  x29, x29, x5, ror #63
    mla      v7.4s, v29.4s, v31.4s
    eor  x30, x30, x25, ror #53
    eor  x26, x26, x22, ror #31
    eor  x27, x27, x6, ror #52
    eor  x28, x28, x21, ror #52
    mul      v1.4s, v8.4s, v22.s[0]
    eor  x29, x29, x14, ror #40
    eor  x30, x30, x3, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x10, ror #11
    sqrdmulh v26.4s, v8.4s, v23.s[0]
    eor  x28, x28, x4, ror #9
    eor  x29, x29, x19, ror #17
    eor  x30, x30, x7, ror #22
    str  x26, [sp, #128]
    trn1     v18.4s, v4.4s, v5.4s
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x9, x26, x9, ror #41
    eor  x13, x26, x13, ror #52
    trn2     v19.4s, v4.4s, v5.4s
    eor  x17, x26, x17, ror #34
    eor  x22, x26, x22, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    trn1     v20.4s, v6.4s, v7.4s
    eor  x8, x26, x8, ror #41
    eor  x12, x26, x12, ror #6
    eor  x16, x26, x16, ror #34
    eor  x21, x26, x21, ror #29
    trn2     v21.4s, v6.4s, v7.4s
    eor  x4, x26, x4, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    trn1     v4.2d,  v18.2d, v20.2d
    eor  x20, x26, x20, ror #15
    eor  x11, x29, x11, ror #20
    eor  x23, x30, x23, ror #11
    eor  x24, x26, x24, ror #22
    trn1     v5.2d,  v19.2d, v21.2d
    eor  x15, x29, x15, ror #47
    eor  x1, x30, x1, ror #16
    eor  x2, x26, x2, ror #62
    eor  x25, x29, x25, ror #9
    trn2     v6.2d,  v18.2d, v20.2d
    eor  x5, x30, x5, ror #10
    eor  x6, x26, x6, ror #3
    eor  x3, x29, x3, ror #28
    eor  x14, x30, x14, ror #51
    trn2     v7.2d,  v19.2d, v21.2d
    eor  x10, x26, x10, ror #26
    eor  x7, x29, x7, ror #42
    eor  x19, x30, x19, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #224]
    bic  x26, x16, x24, ror #48
    sub      v10.4s, v4.4s, v5.4s
    bic  x27, x14, x16, ror #1
    add      v4.4s, v4.4s, v5.4s
    bic  x28, x7, x14, ror #46
    mul      v3.4s, v9.4s, v22.s[1]
    bic  x29, x0, x7, ror #30
    bic  x30, x24, x0, ror #3
    sqrdmulh v27.4s, v9.4s, v23.s[1]
    eor  x0, x26, x0, ror #51
    sub      v11.4s, v6.4s, v7.4s
    eor  x24, x27, x24, ror #49
    add      v6.4s, v6.4s, v7.4s
    eor  x16, x28, x16, ror #47
    eor  x14, x29, x14, ror #12
    mla      v1.4s, v26.4s, v31.4s
    eor  x7, x30, x7, ror #33
    mul      v5.4s, v10.4s, v24.s[0]
    movz x26, #0x88
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x0, x0, x26, ror #27
    bic  x26, x13, x15, ror #27
    sub      v8.4s, v0.4s, v2.4s
    bic  x27, x6, x13, ror #1
    add      v0.4s, v0.4s, v2.4s
    bic  x28, x4, x6, ror #1
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x23, x4, ror #54
    bic  x30, x15, x23, ror #45
    mul      v7.4s, v11.4s, v24.s[1]
    eor  x23, x26, x23, ror #8
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x15, x27, x15, ror #28
    eor  x13, x28, x13, ror #2
    sub      v9.4s, v1.4s, v3.4s
    eor  x6, x29, x6, ror #55
    add      v1.4s, v1.4s, v3.4s
    eor  x4, x30, x4, ror #35
    bic  x26, x5, x12, ror #42
    mla      v5.4s, v28.4s, v31.4s
    bic  x27, x3, x5, ror #36
    mul      v2.4s, v8.4s, v22.s[2]
    bic  x28, x22, x3, ror #54
    sqrdmulh v26.4s, v8.4s, v23.s[2]
    bic  x29, x20, x22, ror #6
    bic  x30, x12, x20, ror #54
    srshr    v16.4s, v0.4s, #23
    eor  x20, x26, x20, ror #32
    sub      v10.4s, v4.4s, v6.4s
    eor  x12, x27, x12, ror #14
    eor  x5, x28, x5, ror #26
    add      v4.4s, v4.4s, v6.4s
    eor  x3, x29, x3, ror #60
    mla      v7.4s, v29.4s, v31.4s
    eor  x22, x30, x22, ror #60
    bic  x26, x2, x9, ror #61
    mul      v3.4s, v9.4s, v22.s[2]
    bic  x27, x21, x2, ror #54
    sqrdmulh v27.4s, v9.4s, v23.s[2]
    bic  x28, x19, x21
    sub      v11.4s, v5.4s, v7.4s
    bic  x29, x11, x19, ror #24
    bic  x30, x9, x11, ror #53
    add      v5.4s, v5.4s, v7.4s
    eor  x11, x26, x11, ror #50
    mla      v2.4s, v26.4s, v31.4s
    eor  x9, x27, x9, ror #51
    eor  x2, x28, x2, ror #54
    mul      v6.4s, v10.4s, v24.s[2]
    eor  x21, x29, x21, ror #24
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x19, x30, x19, ror #13
    bic  x26, x25, x1, ror #37
    mla      v0.4s, v16.4s, v31.4s
    bic  x27, x17, x25, ror #46
    srshr    v17.4s, v4.4s, #23
    bic  x28, x10, x17, ror #48
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x8, x10, ror #45
    mul      v7.4s, v11.4s, v24.s[2]
    bic  x30, x1, x8, ror #16
    eor  x8, x26, x8, ror #53
    sqrdmulh v29.4s, v11.4s, v25.s[2]
    eor  x1, x27, x1, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x25, x28, x25, ror #30
    mla      v4.4s, v17.4s, v31.4s
    eor  x17, x29, x17, ror #29
    mla      v7.4s, v29.4s, v31.4s
    eor  x10, x30, x10, ror #61
    ldp      x26, x27, [sp, #144]
    stp      q0, q1, [x26, #0]
    stp      q2, q3, [x26, #32]
    stp      q4, q5, [x26, #64]
    stp      q6, q7, [x26, #96]
    add      x26, x26, #128
    add      x27, x27, #256
    stp      x26, x27, [sp, #144]
    /* Pass 1 iter 5 + Keccak rounds 10, 11 */
    ldp      x26, x27, [sp, #144]
    ld4      {v0.4s, v1.4s, v2.4s, v3.4s}, [x26], #64
    ld4      {v4.4s, v5.4s, v6.4s, v7.4s}, [x26], #64
    ldp      q16, q17, [x27, #0]
    ldp      q18, q19, [x27, #32]
    ldp      q20, q21, [x27, #128]
    ldp      q22, q23, [x27, #160]
    eor  x26, x23, x20, ror #11
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x24, x15, ror #48
    eor  x28, x16, x13, ror #29
    eor  x29, x14, x6, ror #5
    eor  x30, x7, x4, ror #27
    eor  x26, x26, x11, ror #34
    add      v0.4s, v0.4s, v1.4s
    eor  x27, x27, x12, ror #24
    eor  x28, x28, x5, ror #16
    eor  x29, x29, x3, ror #40
    eor  x30, x30, x22, ror #53
    eor  x26, x26, x8, ror #8
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x9, ror #29
    eor  x28, x28, x2, ror #11
    eor  x29, x29, x21, ror #17
    eor  x30, x30, x19, ror #31
    eor  x26, x26, x0, ror #16
    add      v2.4s, v2.4s, v3.4s
    eor  x27, x27, x1, ror #11
    eor  x28, x28, x25, ror #9
    eor  x29, x29, x17, ror #58
    eor  x30, x30, x10, ror #45
    str  x26, [sp, #128]
    mul      v1.4s, v8.4s, v16.4s
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x23, x26, x23
    eor  x20, x26, x20, ror #11
    eor  x11, x26, x11, ror #34
    eor  x8, x26, x8, ror #8
    sqrdmulh v26.4s, v8.4s, v17.4s
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    eor  x16, x26, x16, ror #18
    eor  x13, x26, x13, ror #47
    eor  x5, x26, x5, ror #34
    sub      v10.4s, v4.4s, v5.4s
    eor  x2, x26, x2, ror #29
    eor  x25, x26, x25, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    add      v4.4s, v4.4s, v5.4s
    eor  x24, x26, x24, ror #15
    eor  x7, x29, x7, ror #61
    eor  x14, x30, x14, ror #34
    eor  x15, x26, x15, ror #63
    eor  x4, x29, x4, ror #24
    mul      v3.4s, v9.4s, v18.4s
    eor  x6, x30, x6, ror #39
    eor  x12, x26, x12, ror #39
    eor  x22, x29, x22, ror #50
    eor  x3, x30, x3, ror #10
    eor  x9, x26, x9, ror #44
    sqrdmulh v27.4s, v9.4s, v19.4s
    eor  x19, x29, x19, ror #28
    eor  x21, x30, x21, ror #51
    eor  x1, x26, x1, ror #26
    eor  x10, x29, x10, ror #42
    eor  x17, x30, x17, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x5, x15, ror #48
    sub      v11.4s, v6.4s, v7.4s
    bic  x27, x21, x5, ror #24
    add      v6.4s, v6.4s, v7.4s
    bic  x28, x10, x21, ror #23
    mla      v1.4s, v26.4s, v31.4s
    bic  x29, x0, x10, ror #53
    mul      v5.4s, v10.4s, v20.4s
    bic  x30, x15, x0, ror #44
    eor  x0, x26, x0, ror #28
    sqrdmulh v28.4s, v10.4s, v21.4s
    eor  x15, x27, x15, ror #8
    sub      v8.4s, v0.4s, v2.4s
    eor  x5, x28, x5, ror #47
    add      v0.4s, v0.4s, v2.4s
    eor  x21, x29, x21, ror #12
    eor  x10, x30, x10, ror #33
    mla      v3.4s, v27.4s, v31.4s
    movz x26, #0x8009
    mul      v7.4s, v11.4s, v22.4s
    movk x26, #0x8000, lsl #16
    sqrdmulh v29.4s, v11.4s, v23.4s
    eor  x0, x0, x26, ror #7
    ldr      x27, [sp, #152]
    ldp      q16, q17, [x27, #192]
    bic  x26, x20, x4, ror #50
    sub      v9.4s, v1.4s, v3.4s
    bic  x27, x9, x20, ror #42
    add      v1.4s, v1.4s, v3.4s
    bic  x28, x25, x9, ror #1
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x14, x25, ror #13
    mul      v2.4s, v8.4s, v24.4s
    bic  x30, x4, x14, ror #22
    sqrdmulh v26.4s, v8.4s, v25.4s
    eor  x14, x26, x14, ror #8
    sub      v10.4s, v4.4s, v6.4s
    eor  x4, x27, x4, ror #28
    add      v4.4s, v4.4s, v6.4s
    eor  x20, x28, x20, ror #43
    mla      v7.4s, v29.4s, v31.4s
    eor  x9, x29, x9, ror #14
    mul      v3.4s, v9.4s, v24.4s
    eor  x25, x30, x25, ror #35
    bic  x26, x3, x13, ror #1
    sqrdmulh v27.4s, v9.4s, v25.4s
    bic  x27, x19, x3, ror #13
    sub      v11.4s, v5.4s, v7.4s
    bic  x28, x8, x19, ror #13
    add      v5.4s, v5.4s, v7.4s
    bic  x29, x24, x8, ror #47
    mla      v2.4s, v26.4s, v31.4s
    bic  x30, x13, x24, ror #54
    mul      v6.4s, v10.4s, v16.4s
    eor  x24, x26, x24, ror #55
    sqrdmulh v28.4s, v10.4s, v17.4s
    eor  x13, x27, x13, ror #14
    mla      v3.4s, v27.4s, v31.4s
    eor  x3, x28, x3, ror #26
    mul      v7.4s, v11.4s, v16.4s
    eor  x19, x29, x19, ror #60
    sqrdmulh v29.4s, v11.4s, v17.4s
    eor  x8, x30, x8, ror #37
    bic  x26, x12, x23, ror #38
    trn1     v18.4s, v0.4s, v1.4s
    bic  x27, x2, x12, ror #54
    trn2     v19.4s, v0.4s, v1.4s
    bic  x28, x17, x2, ror #23
    trn1     v20.4s, v2.4s, v3.4s
    bic  x29, x7, x17, ror #1
    trn2     v21.4s, v2.4s, v3.4s
    bic  x30, x23, x7, ror #12
    eor  x7, x26, x7, ror #50
    trn1     v0.2d,  v18.2d, v20.2d
    eor  x23, x27, x23, ror #28
    trn1     v1.2d,  v19.2d, v21.2d
    eor  x12, x28, x12, ror #13
    trn2     v2.2d,  v18.2d, v20.2d
    eor  x2, x29, x2, ror #24
    trn2     v3.2d,  v19.2d, v21.2d
    eor  x17, x30, x17, ror #13
    ldr      x27, [sp, #152]
    ldp      q22, q23, [x27, #96]
    bic  x26, x22, x6, ror #14
    sub      v8.4s, v0.4s, v1.4s
    bic  x27, x11, x22, ror #5
    bic  x28, x1, x11, ror #25
    bic  x29, x16, x1, ror #45
    add      v0.4s, v0.4s, v1.4s
    bic  x30, x6, x16, ror #39
    eor  x16, x26, x16, ror #53
    eor  x6, x27, x6, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x22, x28, x22, ror #30
    eor  x11, x29, x11, ror #6
    eor  x1, x30, x1, ror #20
    eor  x26, x14, x24, ror #11
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x15, x4, ror #7
    eor  x28, x5, x20, ror #29
    eor  x29, x21, x9, ror #5
    eor  x30, x10, x25, ror #27
    add      v2.4s, v2.4s, v3.4s
    eor  x26, x26, x7, ror #57
    eor  x27, x27, x13, ror #47
    eor  x28, x28, x3, ror #57
    eor  x29, x29, x19, ror #63
    mla      v7.4s, v29.4s, v31.4s
    eor  x30, x30, x8, ror #53
    eor  x26, x26, x16, ror #31
    eor  x27, x27, x23, ror #52
    eor  x28, x28, x12, ror #52
    mul      v1.4s, v8.4s, v22.s[0]
    eor  x29, x29, x2, ror #40
    eor  x30, x30, x17, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x6, ror #11
    sqrdmulh v26.4s, v8.4s, v23.s[0]
    eor  x28, x28, x22, ror #9
    eor  x29, x29, x11, ror #17
    eor  x30, x30, x1, ror #22
    str  x26, [sp, #128]
    trn1     v18.4s, v4.4s, v5.4s
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x14, x26, x14, ror #41
    eor  x24, x26, x24, ror #52
    trn2     v19.4s, v4.4s, v5.4s
    eor  x7, x26, x7, ror #34
    eor  x16, x26, x16, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    trn1     v20.4s, v6.4s, v7.4s
    eor  x5, x26, x5, ror #41
    eor  x20, x26, x20, ror #6
    eor  x3, x26, x3, ror #34
    eor  x12, x26, x12, ror #29
    trn2     v21.4s, v6.4s, v7.4s
    eor  x22, x26, x22, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    trn1     v4.2d,  v18.2d, v20.2d
    eor  x15, x26, x15, ror #15
    eor  x10, x29, x10, ror #20
    eor  x21, x30, x21, ror #11
    eor  x4, x26, x4, ror #22
    trn1     v5.2d,  v19.2d, v21.2d
    eor  x25, x29, x25, ror #47
    eor  x9, x30, x9, ror #16
    eor  x13, x26, x13, ror #62
    eor  x8, x29, x8, ror #9
    trn2     v6.2d,  v18.2d, v20.2d
    eor  x19, x30, x19, ror #10
    eor  x23, x26, x23, ror #3
    eor  x17, x29, x17, ror #28
    eor  x2, x30, x2, ror #51
    trn2     v7.2d,  v19.2d, v21.2d
    eor  x6, x26, x6, ror #26
    eor  x1, x29, x1, ror #42
    eor  x11, x30, x11, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #224]
    bic  x26, x3, x4, ror #48
    sub      v10.4s, v4.4s, v5.4s
    bic  x27, x2, x3, ror #1
    add      v4.4s, v4.4s, v5.4s
    bic  x28, x1, x2, ror #46
    mul      v3.4s, v9.4s, v22.s[1]
    bic  x29, x0, x1, ror #30
    bic  x30, x4, x0, ror #3
    sqrdmulh v27.4s, v9.4s, v23.s[1]
    eor  x0, x26, x0, ror #51
    sub      v11.4s, v6.4s, v7.4s
    eor  x4, x27, x4, ror #49
    eor  x3, x28, x3, ror #47
    add      v6.4s, v6.4s, v7.4s
    eor  x2, x29, x2, ror #12
    mla      v1.4s, v26.4s, v31.4s
    eor  x1, x30, x1, ror #33
    movz x26, #0xa
    mul      v5.4s, v10.4s, v24.s[0]
    movk x26, #0x8000, lsl #16
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x0, x0, x26, ror #10
    bic  x26, x24, x25, ror #27
    sub      v8.4s, v0.4s, v2.4s
    bic  x27, x23, x24, ror #1
    add      v0.4s, v0.4s, v2.4s
    bic  x28, x22, x23, ror #1
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x21, x22, ror #54
    bic  x30, x25, x21, ror #45
    mul      v7.4s, v11.4s, v24.s[1]
    eor  x21, x26, x21, ror #8
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x25, x27, x25, ror #28
    eor  x24, x28, x24, ror #2
    sub      v9.4s, v1.4s, v3.4s
    eor  x23, x29, x23, ror #55
    add      v1.4s, v1.4s, v3.4s
    eor  x22, x30, x22, ror #35
    bic  x26, x19, x20, ror #42
    mla      v5.4s, v28.4s, v31.4s
    bic  x27, x17, x19, ror #36
    mul      v2.4s, v8.4s, v22.s[2]
    bic  x28, x16, x17, ror #54
    sqrdmulh v26.4s, v8.4s, v23.s[2]
    bic  x29, x15, x16, ror #6
    bic  x30, x20, x15, ror #54
    srshr    v16.4s, v0.4s, #23
    eor  x15, x26, x15, ror #32
    sub      v10.4s, v4.4s, v6.4s
    eor  x20, x27, x20, ror #14
    eor  x19, x28, x19, ror #26
    add      v4.4s, v4.4s, v6.4s
    eor  x17, x29, x17, ror #60
    mla      v7.4s, v29.4s, v31.4s
    eor  x16, x30, x16, ror #60
    bic  x26, x13, x14, ror #61
    mul      v3.4s, v9.4s, v22.s[2]
    bic  x27, x12, x13, ror #54
    sqrdmulh v27.4s, v9.4s, v23.s[2]
    bic  x28, x11, x12
    sub      v11.4s, v5.4s, v7.4s
    bic  x29, x10, x11, ror #24
    bic  x30, x14, x10, ror #53
    add      v5.4s, v5.4s, v7.4s
    eor  x10, x26, x10, ror #50
    mla      v2.4s, v26.4s, v31.4s
    eor  x14, x27, x14, ror #51
    eor  x13, x28, x13, ror #54
    mul      v6.4s, v10.4s, v24.s[2]
    eor  x12, x29, x12, ror #24
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x11, x30, x11, ror #13
    bic  x26, x8, x9, ror #37
    mla      v0.4s, v16.4s, v31.4s
    bic  x27, x7, x8, ror #46
    srshr    v17.4s, v4.4s, #23
    bic  x28, x6, x7, ror #48
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x5, x6, ror #45
    mul      v7.4s, v11.4s, v24.s[2]
    bic  x30, x9, x5, ror #16
    eor  x5, x26, x5, ror #53
    sqrdmulh v29.4s, v11.4s, v25.s[2]
    eor  x9, x27, x9, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x8, x28, x8, ror #30
    mla      v4.4s, v17.4s, v31.4s
    eor  x7, x29, x7, ror #29
    mla      v7.4s, v29.4s, v31.4s
    eor  x6, x30, x6, ror #61
    ldp      x26, x27, [sp, #144]
    stp      q0, q1, [x26, #0]
    stp      q2, q3, [x26, #32]
    stp      q4, q5, [x26, #64]
    stp      q6, q7, [x26, #96]
    add      x26, x26, #128
    add      x27, x27, #256
    stp      x26, x27, [sp, #144]
    /* Pass 1 iter 6 + Keccak rounds 12, 13 */
    ldp      x26, x27, [sp, #144]
    ld4      {v0.4s, v1.4s, v2.4s, v3.4s}, [x26], #64
    ld4      {v4.4s, v5.4s, v6.4s, v7.4s}, [x26], #64
    ldp      q16, q17, [x27, #0]
    ldp      q18, q19, [x27, #32]
    ldp      q20, q21, [x27, #128]
    ldp      q22, q23, [x27, #160]
    eor  x26, x21, x15, ror #11
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x4, x25, ror #48
    eor  x28, x3, x24, ror #29
    eor  x29, x2, x23, ror #5
    eor  x30, x1, x22, ror #27
    eor  x26, x26, x10, ror #34
    add      v0.4s, v0.4s, v1.4s
    eor  x27, x27, x20, ror #24
    eor  x28, x28, x19, ror #16
    eor  x29, x29, x17, ror #40
    eor  x30, x30, x16, ror #53
    eor  x26, x26, x5, ror #8
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x14, ror #29
    eor  x28, x28, x13, ror #11
    eor  x29, x29, x12, ror #17
    eor  x30, x30, x11, ror #31
    eor  x26, x26, x0, ror #16
    add      v2.4s, v2.4s, v3.4s
    eor  x27, x27, x9, ror #11
    eor  x28, x28, x8, ror #9
    eor  x29, x29, x7, ror #58
    eor  x30, x30, x6, ror #45
    str  x26, [sp, #128]
    mul      v1.4s, v8.4s, v16.4s
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x21, x26, x21
    eor  x15, x26, x15, ror #11
    eor  x10, x26, x10, ror #34
    eor  x5, x26, x5, ror #8
    sqrdmulh v26.4s, v8.4s, v17.4s
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    eor  x3, x26, x3, ror #18
    eor  x24, x26, x24, ror #47
    eor  x19, x26, x19, ror #34
    sub      v10.4s, v4.4s, v5.4s
    eor  x13, x26, x13, ror #29
    eor  x8, x26, x8, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    add      v4.4s, v4.4s, v5.4s
    eor  x4, x26, x4, ror #15
    eor  x1, x29, x1, ror #61
    eor  x2, x30, x2, ror #34
    eor  x25, x26, x25, ror #63
    eor  x22, x29, x22, ror #24
    mul      v3.4s, v9.4s, v18.4s
    eor  x23, x30, x23, ror #39
    eor  x20, x26, x20, ror #39
    eor  x16, x29, x16, ror #50
    eor  x17, x30, x17, ror #10
    eor  x14, x26, x14, ror #44
    sqrdmulh v27.4s, v9.4s, v19.4s
    eor  x11, x29, x11, ror #28
    eor  x12, x30, x12, ror #51
    eor  x9, x26, x9, ror #26
    eor  x6, x29, x6, ror #42
    eor  x7, x30, x7, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x19, x25, ror #48
    sub      v11.4s, v6.4s, v7.4s
    bic  x27, x12, x19, ror #24
    add      v6.4s, v6.4s, v7.4s
    bic  x28, x6, x12, ror #23
    mla      v1.4s, v26.4s, v31.4s
    bic  x29, x0, x6, ror #53
    mul      v5.4s, v10.4s, v20.4s
    bic  x30, x25, x0, ror #44
    eor  x0, x26, x0, ror #28
    sqrdmulh v28.4s, v10.4s, v21.4s
    eor  x25, x27, x25, ror #8
    sub      v8.4s, v0.4s, v2.4s
    eor  x19, x28, x19, ror #47
    add      v0.4s, v0.4s, v2.4s
    eor  x12, x29, x12, ror #12
    eor  x6, x30, x6, ror #33
    mla      v3.4s, v27.4s, v31.4s
    movz x26, #0x808b
    mul      v7.4s, v11.4s, v22.4s
    movk x26, #0x8000, lsl #16
    sqrdmulh v29.4s, v11.4s, v23.4s
    eor  x0, x0, x26, ror #54
    ldr      x27, [sp, #152]
    ldp      q16, q17, [x27, #192]
    bic  x26, x15, x22, ror #50
    sub      v9.4s, v1.4s, v3.4s
    bic  x27, x14, x15, ror #42
    add      v1.4s, v1.4s, v3.4s
    bic  x28, x8, x14, ror #1
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x2, x8, ror #13
    mul      v2.4s, v8.4s, v24.4s
    bic  x30, x22, x2, ror #22
    sqrdmulh v26.4s, v8.4s, v25.4s
    eor  x2, x26, x2, ror #8
    sub      v10.4s, v4.4s, v6.4s
    eor  x22, x27, x22, ror #28
    add      v4.4s, v4.4s, v6.4s
    eor  x15, x28, x15, ror #43
    mla      v7.4s, v29.4s, v31.4s
    eor  x14, x29, x14, ror #14
    mul      v3.4s, v9.4s, v24.4s
    eor  x8, x30, x8, ror #35
    bic  x26, x17, x24, ror #1
    sqrdmulh v27.4s, v9.4s, v25.4s
    bic  x27, x11, x17, ror #13
    sub      v11.4s, v5.4s, v7.4s
    bic  x28, x5, x11, ror #13
    add      v5.4s, v5.4s, v7.4s
    bic  x29, x4, x5, ror #47
    mla      v2.4s, v26.4s, v31.4s
    bic  x30, x24, x4, ror #54
    mul      v6.4s, v10.4s, v16.4s
    eor  x4, x26, x4, ror #55
    sqrdmulh v28.4s, v10.4s, v17.4s
    eor  x24, x27, x24, ror #14
    mla      v3.4s, v27.4s, v31.4s
    eor  x17, x28, x17, ror #26
    mul      v7.4s, v11.4s, v16.4s
    eor  x11, x29, x11, ror #60
    sqrdmulh v29.4s, v11.4s, v17.4s
    eor  x5, x30, x5, ror #37
    bic  x26, x20, x21, ror #38
    trn1     v18.4s, v0.4s, v1.4s
    bic  x27, x13, x20, ror #54
    trn2     v19.4s, v0.4s, v1.4s
    bic  x28, x7, x13, ror #23
    trn1     v20.4s, v2.4s, v3.4s
    bic  x29, x1, x7, ror #1
    trn2     v21.4s, v2.4s, v3.4s
    bic  x30, x21, x1, ror #12
    eor  x1, x26, x1, ror #50
    trn1     v0.2d,  v18.2d, v20.2d
    eor  x21, x27, x21, ror #28
    trn1     v1.2d,  v19.2d, v21.2d
    eor  x20, x28, x20, ror #13
    trn2     v2.2d,  v18.2d, v20.2d
    eor  x13, x29, x13, ror #24
    trn2     v3.2d,  v19.2d, v21.2d
    eor  x7, x30, x7, ror #13
    ldr      x27, [sp, #152]
    ldp      q22, q23, [x27, #96]
    bic  x26, x16, x23, ror #14
    sub      v8.4s, v0.4s, v1.4s
    bic  x27, x10, x16, ror #5
    bic  x28, x9, x10, ror #25
    bic  x29, x3, x9, ror #45
    add      v0.4s, v0.4s, v1.4s
    bic  x30, x23, x3, ror #39
    eor  x3, x26, x3, ror #53
    eor  x23, x27, x23, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x16, x28, x16, ror #30
    eor  x10, x29, x10, ror #6
    eor  x9, x30, x9, ror #20
    eor  x26, x2, x4, ror #11
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x25, x22, ror #7
    eor  x28, x19, x15, ror #29
    eor  x29, x12, x14, ror #5
    eor  x30, x6, x8, ror #27
    add      v2.4s, v2.4s, v3.4s
    eor  x26, x26, x1, ror #57
    eor  x27, x27, x24, ror #47
    eor  x28, x28, x17, ror #57
    eor  x29, x29, x11, ror #63
    mla      v7.4s, v29.4s, v31.4s
    eor  x30, x30, x5, ror #53
    eor  x26, x26, x3, ror #31
    eor  x27, x27, x21, ror #52
    eor  x28, x28, x20, ror #52
    mul      v1.4s, v8.4s, v22.s[0]
    eor  x29, x29, x13, ror #40
    eor  x30, x30, x7, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x23, ror #11
    sqrdmulh v26.4s, v8.4s, v23.s[0]
    eor  x28, x28, x16, ror #9
    eor  x29, x29, x10, ror #17
    eor  x30, x30, x9, ror #22
    str  x26, [sp, #128]
    trn1     v18.4s, v4.4s, v5.4s
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x2, x26, x2, ror #41
    eor  x4, x26, x4, ror #52
    trn2     v19.4s, v4.4s, v5.4s
    eor  x1, x26, x1, ror #34
    eor  x3, x26, x3, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    trn1     v20.4s, v6.4s, v7.4s
    eor  x19, x26, x19, ror #41
    eor  x15, x26, x15, ror #6
    eor  x17, x26, x17, ror #34
    eor  x20, x26, x20, ror #29
    trn2     v21.4s, v6.4s, v7.4s
    eor  x16, x26, x16, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    trn1     v4.2d,  v18.2d, v20.2d
    eor  x25, x26, x25, ror #15
    eor  x6, x29, x6, ror #20
    eor  x12, x30, x12, ror #11
    eor  x22, x26, x22, ror #22
    trn1     v5.2d,  v19.2d, v21.2d
    eor  x8, x29, x8, ror #47
    eor  x14, x30, x14, ror #16
    eor  x24, x26, x24, ror #62
    eor  x5, x29, x5, ror #9
    trn2     v6.2d,  v18.2d, v20.2d
    eor  x11, x30, x11, ror #10
    eor  x21, x26, x21, ror #3
    eor  x7, x29, x7, ror #28
    eor  x13, x30, x13, ror #51
    trn2     v7.2d,  v19.2d, v21.2d
    eor  x23, x26, x23, ror #26
    eor  x9, x29, x9, ror #42
    eor  x10, x30, x10, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #224]
    bic  x26, x17, x22, ror #48
    sub      v10.4s, v4.4s, v5.4s
    bic  x27, x13, x17, ror #1
    add      v4.4s, v4.4s, v5.4s
    bic  x28, x9, x13, ror #46
    mul      v3.4s, v9.4s, v22.s[1]
    bic  x29, x0, x9, ror #30
    bic  x30, x22, x0, ror #3
    sqrdmulh v27.4s, v9.4s, v23.s[1]
    eor  x0, x26, x0, ror #51
    sub      v11.4s, v6.4s, v7.4s
    eor  x22, x27, x22, ror #49
    eor  x17, x28, x17, ror #47
    add      v6.4s, v6.4s, v7.4s
    eor  x13, x29, x13, ror #12
    mla      v1.4s, v26.4s, v31.4s
    eor  x9, x30, x9, ror #33
    movz x26, #0x8b
    mul      v5.4s, v10.4s, v24.s[0]
    movk x26, #0x8000, lsl #48
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x0, x0, x26, ror #57
    bic  x26, x4, x8, ror #27
    sub      v8.4s, v0.4s, v2.4s
    bic  x27, x21, x4, ror #1
    add      v0.4s, v0.4s, v2.4s
    bic  x28, x16, x21, ror #1
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x12, x16, ror #54
    bic  x30, x8, x12, ror #45
    mul      v7.4s, v11.4s, v24.s[1]
    eor  x12, x26, x12, ror #8
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x8, x27, x8, ror #28
    eor  x4, x28, x4, ror #2
    sub      v9.4s, v1.4s, v3.4s
    eor  x21, x29, x21, ror #55
    add      v1.4s, v1.4s, v3.4s
    eor  x16, x30, x16, ror #35
    bic  x26, x11, x15, ror #42
    mla      v5.4s, v28.4s, v31.4s
    bic  x27, x7, x11, ror #36
    mul      v2.4s, v8.4s, v22.s[2]
    bic  x28, x3, x7, ror #54
    sqrdmulh v26.4s, v8.4s, v23.s[2]
    bic  x29, x25, x3, ror #6
    bic  x30, x15, x25, ror #54
    srshr    v16.4s, v0.4s, #23
    eor  x25, x26, x25, ror #32
    sub      v10.4s, v4.4s, v6.4s
    eor  x15, x27, x15, ror #14
    eor  x11, x28, x11, ror #26
    add      v4.4s, v4.4s, v6.4s
    eor  x7, x29, x7, ror #60
    mla      v7.4s, v29.4s, v31.4s
    eor  x3, x30, x3, ror #60
    bic  x26, x24, x2, ror #61
    mul      v3.4s, v9.4s, v22.s[2]
    bic  x27, x20, x24, ror #54
    sqrdmulh v27.4s, v9.4s, v23.s[2]
    bic  x28, x10, x20
    sub      v11.4s, v5.4s, v7.4s
    bic  x29, x6, x10, ror #24
    bic  x30, x2, x6, ror #53
    add      v5.4s, v5.4s, v7.4s
    eor  x6, x26, x6, ror #50
    mla      v2.4s, v26.4s, v31.4s
    eor  x2, x27, x2, ror #51
    eor  x24, x28, x24, ror #54
    mul      v6.4s, v10.4s, v24.s[2]
    eor  x20, x29, x20, ror #24
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x10, x30, x10, ror #13
    bic  x26, x5, x14, ror #37
    mla      v0.4s, v16.4s, v31.4s
    bic  x27, x1, x5, ror #46
    srshr    v17.4s, v4.4s, #23
    bic  x28, x23, x1, ror #48
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x19, x23, ror #45
    mul      v7.4s, v11.4s, v24.s[2]
    bic  x30, x14, x19, ror #16
    eor  x19, x26, x19, ror #53
    sqrdmulh v29.4s, v11.4s, v25.s[2]
    eor  x14, x27, x14, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x5, x28, x5, ror #30
    mla      v4.4s, v17.4s, v31.4s
    eor  x1, x29, x1, ror #29
    mla      v7.4s, v29.4s, v31.4s
    eor  x23, x30, x23, ror #61
    ldp      x26, x27, [sp, #144]
    stp      q0, q1, [x26, #0]
    stp      q2, q3, [x26, #32]
    stp      q4, q5, [x26, #64]
    stp      q6, q7, [x26, #96]
    add      x26, x26, #128
    add      x27, x27, #256
    stp      x26, x27, [sp, #144]
    /* Pass 1 iter 7 + Keccak rounds 14, 15 */
    ldp      x26, x27, [sp, #144]
    ld4      {v0.4s, v1.4s, v2.4s, v3.4s}, [x26], #64
    ld4      {v4.4s, v5.4s, v6.4s, v7.4s}, [x26], #64
    ldp      q16, q17, [x27, #0]
    ldp      q18, q19, [x27, #32]
    ldp      q20, q21, [x27, #128]
    ldp      q22, q23, [x27, #160]
    eor  x26, x12, x25, ror #11
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x22, x8, ror #48
    eor  x28, x17, x4, ror #29
    eor  x29, x13, x21, ror #5
    eor  x30, x9, x16, ror #27
    eor  x26, x26, x6, ror #34
    add      v0.4s, v0.4s, v1.4s
    eor  x27, x27, x15, ror #24
    eor  x28, x28, x11, ror #16
    eor  x29, x29, x7, ror #40
    eor  x30, x30, x3, ror #53
    eor  x26, x26, x19, ror #8
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x2, ror #29
    eor  x28, x28, x24, ror #11
    eor  x29, x29, x20, ror #17
    eor  x30, x30, x10, ror #31
    eor  x26, x26, x0, ror #16
    add      v2.4s, v2.4s, v3.4s
    eor  x27, x27, x14, ror #11
    eor  x28, x28, x5, ror #9
    eor  x29, x29, x1, ror #58
    eor  x30, x30, x23, ror #45
    str  x26, [sp, #128]
    mul      v1.4s, v8.4s, v16.4s
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x12, x26, x12
    eor  x25, x26, x25, ror #11
    eor  x6, x26, x6, ror #34
    eor  x19, x26, x19, ror #8
    sqrdmulh v26.4s, v8.4s, v17.4s
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    eor  x17, x26, x17, ror #18
    eor  x4, x26, x4, ror #47
    eor  x11, x26, x11, ror #34
    sub      v10.4s, v4.4s, v5.4s
    eor  x24, x26, x24, ror #29
    eor  x5, x26, x5, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    add      v4.4s, v4.4s, v5.4s
    eor  x22, x26, x22, ror #15
    eor  x9, x29, x9, ror #61
    eor  x13, x30, x13, ror #34
    eor  x8, x26, x8, ror #63
    eor  x16, x29, x16, ror #24
    mul      v3.4s, v9.4s, v18.4s
    eor  x21, x30, x21, ror #39
    eor  x15, x26, x15, ror #39
    eor  x3, x29, x3, ror #50
    eor  x7, x30, x7, ror #10
    eor  x2, x26, x2, ror #44
    sqrdmulh v27.4s, v9.4s, v19.4s
    eor  x10, x29, x10, ror #28
    eor  x20, x30, x20, ror #51
    eor  x14, x26, x14, ror #26
    eor  x23, x29, x23, ror #42
    eor  x1, x30, x1, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x11, x8, ror #48
    sub      v11.4s, v6.4s, v7.4s
    bic  x27, x20, x11, ror #24
    add      v6.4s, v6.4s, v7.4s
    bic  x28, x23, x20, ror #23
    mla      v1.4s, v26.4s, v31.4s
    bic  x29, x0, x23, ror #53
    mul      v5.4s, v10.4s, v20.4s
    bic  x30, x8, x0, ror #44
    eor  x0, x26, x0, ror #28
    sqrdmulh v28.4s, v10.4s, v21.4s
    eor  x8, x27, x8, ror #8
    sub      v8.4s, v0.4s, v2.4s
    eor  x11, x28, x11, ror #47
    add      v0.4s, v0.4s, v2.4s
    eor  x20, x29, x20, ror #12
    eor  x23, x30, x23, ror #33
    mla      v3.4s, v27.4s, v31.4s
    movz x26, #0x8089
    mul      v7.4s, v11.4s, v22.4s
    movk x26, #0x8000, lsl #48
    sqrdmulh v29.4s, v11.4s, v23.4s
    eor  x0, x0, x26, ror #37
    ldr      x27, [sp, #152]
    ldp      q16, q17, [x27, #192]
    bic  x26, x25, x16, ror #50
    sub      v9.4s, v1.4s, v3.4s
    bic  x27, x2, x25, ror #42
    add      v1.4s, v1.4s, v3.4s
    bic  x28, x5, x2, ror #1
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x13, x5, ror #13
    mul      v2.4s, v8.4s, v24.4s
    bic  x30, x16, x13, ror #22
    sqrdmulh v26.4s, v8.4s, v25.4s
    eor  x13, x26, x13, ror #8
    sub      v10.4s, v4.4s, v6.4s
    eor  x16, x27, x16, ror #28
    add      v4.4s, v4.4s, v6.4s
    eor  x25, x28, x25, ror #43
    mla      v7.4s, v29.4s, v31.4s
    eor  x2, x29, x2, ror #14
    mul      v3.4s, v9.4s, v24.4s
    eor  x5, x30, x5, ror #35
    bic  x26, x7, x4, ror #1
    sqrdmulh v27.4s, v9.4s, v25.4s
    bic  x27, x10, x7, ror #13
    sub      v11.4s, v5.4s, v7.4s
    bic  x28, x19, x10, ror #13
    add      v5.4s, v5.4s, v7.4s
    bic  x29, x22, x19, ror #47
    mla      v2.4s, v26.4s, v31.4s
    bic  x30, x4, x22, ror #54
    mul      v6.4s, v10.4s, v16.4s
    eor  x22, x26, x22, ror #55
    sqrdmulh v28.4s, v10.4s, v17.4s
    eor  x4, x27, x4, ror #14
    mla      v3.4s, v27.4s, v31.4s
    eor  x7, x28, x7, ror #26
    mul      v7.4s, v11.4s, v16.4s
    eor  x10, x29, x10, ror #60
    sqrdmulh v29.4s, v11.4s, v17.4s
    eor  x19, x30, x19, ror #37
    bic  x26, x15, x12, ror #38
    trn1     v18.4s, v0.4s, v1.4s
    bic  x27, x24, x15, ror #54
    trn2     v19.4s, v0.4s, v1.4s
    bic  x28, x1, x24, ror #23
    trn1     v20.4s, v2.4s, v3.4s
    bic  x29, x9, x1, ror #1
    trn2     v21.4s, v2.4s, v3.4s
    bic  x30, x12, x9, ror #12
    eor  x9, x26, x9, ror #50
    trn1     v0.2d,  v18.2d, v20.2d
    eor  x12, x27, x12, ror #28
    trn1     v1.2d,  v19.2d, v21.2d
    eor  x15, x28, x15, ror #13
    trn2     v2.2d,  v18.2d, v20.2d
    eor  x24, x29, x24, ror #24
    trn2     v3.2d,  v19.2d, v21.2d
    eor  x1, x30, x1, ror #13
    ldr      x27, [sp, #152]
    ldp      q22, q23, [x27, #96]
    bic  x26, x3, x21, ror #14
    sub      v8.4s, v0.4s, v1.4s
    bic  x27, x6, x3, ror #5
    bic  x28, x14, x6, ror #25
    bic  x29, x17, x14, ror #45
    add      v0.4s, v0.4s, v1.4s
    bic  x30, x21, x17, ror #39
    eor  x17, x26, x17, ror #53
    eor  x21, x27, x21, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x3, x28, x3, ror #30
    eor  x6, x29, x6, ror #6
    eor  x14, x30, x14, ror #20
    eor  x26, x13, x22, ror #11
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x8, x16, ror #7
    eor  x28, x11, x25, ror #29
    eor  x29, x20, x2, ror #5
    eor  x30, x23, x5, ror #27
    add      v2.4s, v2.4s, v3.4s
    eor  x26, x26, x9, ror #57
    eor  x27, x27, x4, ror #47
    eor  x28, x28, x7, ror #57
    eor  x29, x29, x10, ror #63
    mla      v7.4s, v29.4s, v31.4s
    eor  x30, x30, x19, ror #53
    eor  x26, x26, x17, ror #31
    eor  x27, x27, x12, ror #52
    eor  x28, x28, x15, ror #52
    mul      v1.4s, v8.4s, v22.s[0]
    eor  x29, x29, x24, ror #40
    eor  x30, x30, x1, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x21, ror #11
    sqrdmulh v26.4s, v8.4s, v23.s[0]
    eor  x28, x28, x3, ror #9
    eor  x29, x29, x6, ror #17
    eor  x30, x30, x14, ror #22
    str  x26, [sp, #128]
    trn1     v18.4s, v4.4s, v5.4s
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x13, x26, x13, ror #41
    eor  x22, x26, x22, ror #52
    trn2     v19.4s, v4.4s, v5.4s
    eor  x9, x26, x9, ror #34
    eor  x17, x26, x17, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    trn1     v20.4s, v6.4s, v7.4s
    eor  x11, x26, x11, ror #41
    eor  x25, x26, x25, ror #6
    eor  x7, x26, x7, ror #34
    eor  x15, x26, x15, ror #29
    trn2     v21.4s, v6.4s, v7.4s
    eor  x3, x26, x3, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    trn1     v4.2d,  v18.2d, v20.2d
    eor  x8, x26, x8, ror #15
    eor  x23, x29, x23, ror #20
    eor  x20, x30, x20, ror #11
    eor  x16, x26, x16, ror #22
    trn1     v5.2d,  v19.2d, v21.2d
    eor  x5, x29, x5, ror #47
    eor  x2, x30, x2, ror #16
    eor  x4, x26, x4, ror #62
    eor  x19, x29, x19, ror #9
    trn2     v6.2d,  v18.2d, v20.2d
    eor  x10, x30, x10, ror #10
    eor  x12, x26, x12, ror #3
    eor  x1, x29, x1, ror #28
    eor  x24, x30, x24, ror #51
    trn2     v7.2d,  v19.2d, v21.2d
    eor  x21, x26, x21, ror #26
    eor  x14, x29, x14, ror #42
    eor  x6, x30, x6, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #224]
    bic  x26, x7, x16, ror #48
    sub      v10.4s, v4.4s, v5.4s
    bic  x27, x24, x7, ror #1
    add      v4.4s, v4.4s, v5.4s
    bic  x28, x14, x24, ror #46
    mul      v3.4s, v9.4s, v22.s[1]
    bic  x29, x0, x14, ror #30
    bic  x30, x16, x0, ror #3
    sqrdmulh v27.4s, v9.4s, v23.s[1]
    eor  x0, x26, x0, ror #51
    sub      v11.4s, v6.4s, v7.4s
    eor  x16, x27, x16, ror #49
    eor  x7, x28, x7, ror #47
    add      v6.4s, v6.4s, v7.4s
    eor  x24, x29, x24, ror #12
    mla      v1.4s, v26.4s, v31.4s
    eor  x14, x30, x14, ror #33
    movz x26, #0x8003
    mul      v5.4s, v10.4s, v24.s[0]
    movk x26, #0x8000, lsl #48
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x0, x0, x26, ror #40
    bic  x26, x22, x5, ror #27
    sub      v8.4s, v0.4s, v2.4s
    bic  x27, x12, x22, ror #1
    add      v0.4s, v0.4s, v2.4s
    bic  x28, x3, x12, ror #1
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x20, x3, ror #54
    bic  x30, x5, x20, ror #45
    mul      v7.4s, v11.4s, v24.s[1]
    eor  x20, x26, x20, ror #8
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x5, x27, x5, ror #28
    eor  x22, x28, x22, ror #2
    sub      v9.4s, v1.4s, v3.4s
    eor  x12, x29, x12, ror #55
    add      v1.4s, v1.4s, v3.4s
    eor  x3, x30, x3, ror #35
    bic  x26, x10, x25, ror #42
    mla      v5.4s, v28.4s, v31.4s
    bic  x27, x1, x10, ror #36
    mul      v2.4s, v8.4s, v22.s[2]
    bic  x28, x17, x1, ror #54
    sqrdmulh v26.4s, v8.4s, v23.s[2]
    bic  x29, x8, x17, ror #6
    bic  x30, x25, x8, ror #54
    srshr    v16.4s, v0.4s, #23
    eor  x8, x26, x8, ror #32
    sub      v10.4s, v4.4s, v6.4s
    eor  x25, x27, x25, ror #14
    eor  x10, x28, x10, ror #26
    add      v4.4s, v4.4s, v6.4s
    eor  x1, x29, x1, ror #60
    mla      v7.4s, v29.4s, v31.4s
    eor  x17, x30, x17, ror #60
    bic  x26, x4, x13, ror #61
    mul      v3.4s, v9.4s, v22.s[2]
    bic  x27, x15, x4, ror #54
    sqrdmulh v27.4s, v9.4s, v23.s[2]
    bic  x28, x6, x15
    sub      v11.4s, v5.4s, v7.4s
    bic  x29, x23, x6, ror #24
    bic  x30, x13, x23, ror #53
    add      v5.4s, v5.4s, v7.4s
    eor  x23, x26, x23, ror #50
    mla      v2.4s, v26.4s, v31.4s
    eor  x13, x27, x13, ror #51
    eor  x4, x28, x4, ror #54
    mul      v6.4s, v10.4s, v24.s[2]
    eor  x15, x29, x15, ror #24
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x6, x30, x6, ror #13
    bic  x26, x19, x2, ror #37
    mla      v0.4s, v16.4s, v31.4s
    bic  x27, x9, x19, ror #46
    srshr    v17.4s, v4.4s, #23
    bic  x28, x21, x9, ror #48
    mla      v3.4s, v27.4s, v31.4s
    bic  x29, x11, x21, ror #45
    mul      v7.4s, v11.4s, v24.s[2]
    bic  x30, x2, x11, ror #16
    eor  x11, x26, x11, ror #53
    sqrdmulh v29.4s, v11.4s, v25.s[2]
    eor  x2, x27, x2, ror #19
    mla      v6.4s, v28.4s, v31.4s
    eor  x19, x28, x19, ror #30
    mla      v4.4s, v17.4s, v31.4s
    eor  x9, x29, x9, ror #29
    mla      v7.4s, v29.4s, v31.4s
    eor  x21, x30, x21, ror #61
    ldp      x26, x27, [sp, #144]
    stp      q0, q1, [x26, #0]
    stp      q2, q3, [x26, #32]
    stp      q4, q5, [x26, #64]
    stp      q6, q7, [x26, #96]
    sub      x26, x26, #896
    TURKEY_ASM_ADR_LOCAL x27, TURKEY_ASM_LOCAL(invntt_p2)
    stp      x26, x27, [sp, #144]
    /* Pass 2 iter 0 + Keccak rounds 16, 17 */
    ldp      x26, x27, [sp, #144]
    ldp      q24, q25, [x27, #0]
    ldr      q0,  [x26, #0]
    ldr      q1,  [x26, #64]
    ldr      q2,  [x26, #128]
    ldr      q3,  [x26, #192]
    ldr      q4,  [x26, #256]
    ldr      q5,  [x26, #320]
    ldr      q6,  [x26, #384]
    ldr      q7,  [x26, #448]
    ldr      q16, [x26, #512]
    ldr      q17, [x26, #576]
    ldr      q18, [x26, #640]
    ldr      q19, [x26, #704]
    ldr      q20, [x26, #768]
    ldr      q21, [x26, #832]
    ldr      q22, [x26, #896]
    ldr      q23, [x26, #960]
    eor  x26, x20, x8, ror #11
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x16, x5, ror #48
    eor  x28, x7, x22, ror #29
    add      v0.4s, v0.4s, v1.4s
    eor  x29, x24, x12, ror #5
    eor  x30, x14, x3, ror #27
    eor  x26, x26, x23, ror #34
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x25, ror #24
    eor  x28, x28, x10, ror #16
    add      v2.4s, v2.4s, v3.4s
    eor  x29, x29, x1, ror #40
    eor  x30, x30, x17, ror #53
    eor  x26, x26, x11, ror #8
    mul      v1.4s, v8.4s, v24.s[0]
    eor  x27, x27, x13, ror #29
    eor  x28, x28, x4, ror #11
    eor  x29, x29, x15, ror #17
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x30, x30, x6, ror #31
    eor  x26, x26, x0, ror #16
    sub      v10.4s, v4.4s, v5.4s
    eor  x27, x27, x2, ror #11
    eor  x28, x28, x19, ror #9
    eor  x29, x29, x9, ror #58
    add      v4.4s, v4.4s, v5.4s
    eor  x30, x30, x21, ror #45
    str  x26, [sp, #128]
    mul      v3.4s, v9.4s, v24.s[1]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x20, x26, x20
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x8, x26, x8, ror #11
    eor  x23, x26, x23, ror #34
    eor  x11, x26, x11, ror #8
    sub      v11.4s, v6.4s, v7.4s
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    add      v6.4s, v6.4s, v7.4s
    eor  x7, x26, x7, ror #18
    eor  x22, x26, x22, ror #47
    eor  x10, x26, x10, ror #34
    mla      v1.4s, v26.4s, v31.4s
    eor  x4, x26, x4, ror #29
    eor  x19, x26, x19, ror #27
    mul      v5.4s, v10.4s, v24.s[2]
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x16, x26, x16, ror #15
    eor  x14, x29, x14, ror #61
    eor  x24, x30, x24, ror #34
    sub      v8.4s, v16.4s, v17.4s
    eor  x5, x26, x5, ror #63
    eor  x3, x29, x3, ror #24
    add      v16.4s, v16.4s, v17.4s
    eor  x12, x30, x12, ror #39
    eor  x25, x26, x25, ror #39
    eor  x17, x29, x17, ror #50
    mla      v3.4s, v27.4s, v31.4s
    eor  x1, x30, x1, ror #10
    eor  x13, x26, x13, ror #44
    mul      v7.4s, v11.4s, v24.s[3]
    eor  x6, x29, x6, ror #28
    eor  x15, x30, x15, ror #51
    eor  x2, x26, x2, ror #26
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x21, x29, x21, ror #42
    eor  x9, x30, x9, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #32]
    bic  x26, x10, x5, ror #48
    sub      v9.4s, v18.4s, v19.4s
    bic  x27, x15, x10, ror #24
    add      v18.4s, v18.4s, v19.4s
    bic  x28, x21, x15, ror #23
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x0, x21, ror #53
    mul      v17.4s, v8.4s, v24.s[0]
    bic  x30, x5, x0, ror #44
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x0, x26, x0, ror #28
    sub      v10.4s, v20.4s, v21.4s
    eor  x5, x27, x5, ror #8
    eor  x10, x28, x10, ror #47
    add      v20.4s, v20.4s, v21.4s
    eor  x15, x29, x15, ror #12
    mla      v7.4s, v29.4s, v31.4s
    eor  x21, x30, x21, ror #33
    mul      v19.4s, v9.4s, v24.s[1]
    movz x26, #0x8002
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    movk x26, #0x8000, lsl #48
    sub      v11.4s, v22.4s, v23.4s
    eor  x0, x0, x26, ror #20
    bic  x26, x8, x3, ror #50
    add      v22.4s, v22.4s, v23.4s
    bic  x27, x13, x8, ror #42
    mla      v17.4s, v26.4s, v31.4s
    bic  x28, x19, x13, ror #1
    mul      v21.4s, v10.4s, v24.s[2]
    bic  x29, x24, x19, ror #13
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x30, x3, x24, ror #22
    sub      v8.4s, v0.4s, v2.4s
    eor  x24, x26, x24, ror #8
    add      v0.4s, v0.4s, v2.4s
    eor  x3, x27, x3, ror #28
    mla      v19.4s, v27.4s, v31.4s
    eor  x8, x28, x8, ror #43
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x13, x29, x13, ror #14
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x19, x30, x19, ror #35
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x1, x22, ror #1
    sub      v9.4s, v1.4s, v3.4s
    add      v1.4s, v1.4s, v3.4s
    bic  x27, x6, x1, ror #13
    mla      v21.4s, v28.4s, v31.4s
    bic  x28, x11, x6, ror #13
    mul      v2.4s, v8.4s, v24.s[0]
    bic  x29, x16, x11, ror #47
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    sub      v10.4s, v4.4s, v6.4s
    bic  x30, x22, x16, ror #54
    add      v4.4s, v4.4s, v6.4s
    eor  x16, x26, x16, ror #55
    mla      v23.4s, v29.4s, v31.4s
    eor  x22, x27, x22, ror #14
    mul      v3.4s, v9.4s, v24.s[0]
    sqrdmulh v27.4s, v9.4s, v25.s[0]
    eor  x1, x28, x1, ror #26
    sub      v11.4s, v5.4s, v7.4s
    eor  x6, x29, x6, ror #60
    add      v5.4s, v5.4s, v7.4s
    eor  x11, x30, x11, ror #37
    mla      v2.4s, v26.4s, v31.4s
    bic  x26, x25, x20, ror #38
    mul      v6.4s, v10.4s, v24.s[1]
    sqrdmulh v28.4s, v10.4s, v25.s[1]
    bic  x27, x4, x25, ror #54
    sub      v8.4s, v16.4s, v18.4s
    bic  x28, x9, x4, ror #23
    add      v16.4s, v16.4s, v18.4s
    bic  x29, x14, x9, ror #1
    mla      v3.4s, v27.4s, v31.4s
    mul      v7.4s, v11.4s, v24.s[1]
    bic  x30, x20, x14, ror #12
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x14, x26, x14, ror #50
    sub      v9.4s, v17.4s, v19.4s
    eor  x20, x27, x20, ror #28
    add      v17.4s, v17.4s, v19.4s
    mla      v6.4s, v28.4s, v31.4s
    eor  x25, x28, x25, ror #13
    mul      v18.4s, v8.4s, v24.s[2]
    eor  x4, x29, x4, ror #24
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x9, x30, x9, ror #13
    sub      v10.4s, v20.4s, v22.4s
    bic  x26, x17, x12, ror #14
    add      v20.4s, v20.4s, v22.4s
    mla      v7.4s, v29.4s, v31.4s
    bic  x27, x23, x17, ror #5
    mul      v19.4s, v9.4s, v24.s[2]
    bic  x28, x2, x23, ror #25
    sqrdmulh v27.4s, v9.4s, v25.s[2]
    sub      v11.4s, v21.4s, v23.4s
    bic  x29, x7, x2, ror #45
    add      v21.4s, v21.4s, v23.4s
    bic  x30, x12, x7, ror #39
    mla      v18.4s, v26.4s, v31.4s
    eor  x7, x26, x7, ror #53
    mul      v22.4s, v10.4s, v24.s[3]
    sqrdmulh v28.4s, v10.4s, v25.s[3]
    eor  x12, x27, x12, ror #19
    sub      v8.4s, v0.4s, v4.4s
    eor  x17, x28, x17, ror #30
    add      v0.4s, v0.4s, v4.4s
    mla      v19.4s, v27.4s, v31.4s
    eor  x23, x29, x23, ror #6
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x2, x30, x2, ror #20
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #96]
    eor  x26, x24, x16, ror #11
    sub      v9.4s, v16.4s, v20.4s
    eor  x27, x5, x3, ror #7
    add      v16.4s, v16.4s, v20.4s
    eor  x28, x10, x8, ror #29
    mla      v22.4s, v28.4s, v31.4s
    eor  x29, x15, x13, ror #5
    mul      v4.4s, v8.4s, v24.s[0]
    eor  x30, x21, x19, ror #27
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x26, x26, x14, ror #57
    sub      v10.4s, v2.4s, v6.4s
    eor  x27, x27, x22, ror #47
    add      v2.4s, v2.4s, v6.4s
    eor  x28, x28, x1, ror #57
    mla      v23.4s, v29.4s, v31.4s
    eor  x29, x29, x6, ror #63
    mul      v20.4s, v9.4s, v24.s[1]
    eor  x30, x30, x11, ror #53
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x26, x26, x7, ror #31
    sub      v11.4s, v18.4s, v22.4s
    eor  x27, x27, x20, ror #52
    add      v18.4s, v18.4s, v22.4s
    eor  x28, x28, x25, ror #52
    mla      v4.4s, v26.4s, v31.4s
    eor  x29, x29, x4, ror #40
    mul      v6.4s, v10.4s, v24.s[0]
    eor  x30, x30, x9, ror #8
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x26, x26, x0, ror #39
    sub      v8.4s, v1.4s, v5.4s
    eor  x27, x27, x12, ror #11
    add      v1.4s, v1.4s, v5.4s
    eor  x28, x28, x17, ror #9
    mla      v20.4s, v27.4s, v31.4s
    eor  x29, x29, x23, ror #17
    mul      v22.4s, v11.4s, v24.s[1]
    eor  x30, x30, x2, ror #22
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    str  x26, [sp, #128]
    sub      v9.4s, v17.4s, v21.4s
    eor  x26, x30, x27, ror #55
    add      v17.4s, v17.4s, v21.4s
    eor  x0, x26, x0, ror #16
    mla      v6.4s, v28.4s, v31.4s
    eor  x24, x26, x24, ror #41
    mul      v5.4s, v8.4s, v24.s[0]
    eor  x16, x26, x16, ror #52
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x14, x26, x14, ror #34
    sub      v10.4s, v3.4s, v7.4s
    eor  x7, x26, x7, ror #8
    add      v3.4s, v3.4s, v7.4s
    eor  x26, x27, x29, ror #51
    mla      v22.4s, v29.4s, v31.4s
    ldr  x27, [sp, #128]
    mul      v21.4s, v9.4s, v24.s[1]
    eor  x10, x26, x10, ror #41
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x8, x26, x8, ror #6
    sub      v11.4s, v19.4s, v23.4s
    eor  x1, x26, x1, ror #34
    add      v19.4s, v19.4s, v23.4s
    eor  x25, x26, x25, ror #29
    mla      v5.4s, v26.4s, v31.4s
    eor  x17, x26, x17, ror #50
    mul      v7.4s, v10.4s, v24.s[0]
    eor  x26, x27, x28, ror #55
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x29, x29, x27, ror #60
    add      v8.4s, v0.4s, v16.4s
    eor  x30, x28, x30, ror #30
    mla      v21.4s, v27.4s, v31.4s
    eor  x5, x26, x5, ror #15
    mul      v23.4s, v11.4s, v24.s[1]
    eor  x21, x29, x21, ror #20
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x15, x30, x15, ror #11
    sub      v9.4s, v0.4s, v16.4s
    eor  x3, x26, x3, ror #22
    mla      v7.4s, v28.4s, v31.4s
    eor  x19, x29, x19, ror #47
    mul      v0.4s, v8.4s, v24.s[2]
    eor  x13, x30, x13, ror #16
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x22, x26, x22, ror #62
    add      v10.4s, v2.4s, v18.4s
    eor  x11, x29, x11, ror #9
    mla      v23.4s, v29.4s, v31.4s
    eor  x6, x30, x6, ror #10
    mul      v16.4s, v9.4s, v24.s[3]
    eor  x20, x26, x20, ror #3
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    eor  x9, x29, x9, ror #28
    sub      v11.4s, v2.4s, v18.4s
    eor  x4, x30, x4, ror #51
    mla      v0.4s, v26.4s, v31.4s
    eor  x12, x26, x12, ror #26
    mul      v2.4s, v10.4s, v24.s[2]
    eor  x2, x29, x2, ror #42
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x23, x30, x23, ror #28
    add      v8.4s, v4.4s, v20.4s
    bic  x26, x1, x3, ror #48
    mla      v16.4s, v27.4s, v31.4s
    bic  x27, x4, x1, ror #1
    mul      v18.4s, v11.4s, v24.s[3]
    bic  x28, x2, x4, ror #46
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    bic  x29, x0, x2, ror #30
    sub      v9.4s, v4.4s, v20.4s
    bic  x30, x3, x0, ror #3
    mla      v2.4s, v28.4s, v31.4s
    eor  x0, x26, x0, ror #51
    mul      v4.4s, v8.4s, v24.s[2]
    eor  x3, x27, x3, ror #49
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x1, x28, x1, ror #47
    add      v10.4s, v6.4s, v22.4s
    eor  x4, x29, x4, ror #12
    mla      v18.4s, v29.4s, v31.4s
    eor  x2, x30, x2, ror #33
    mul      v20.4s, v9.4s, v24.s[3]
    movz x26, #0x80
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    movk x26, #0x8000, lsl #48
    sub      v11.4s, v6.4s, v22.4s
    eor  x0, x0, x26, ror #23
    mla      v4.4s, v26.4s, v31.4s
    bic  x26, x16, x19, ror #27
    mul      v6.4s, v10.4s, v24.s[2]
    bic  x27, x20, x16, ror #1
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x28, x17, x20, ror #1
    add      v8.4s, v1.4s, v17.4s
    bic  x29, x15, x17, ror #54
    mla      v20.4s, v27.4s, v31.4s
    bic  x30, x19, x15, ror #45
    mul      v22.4s, v11.4s, v24.s[3]
    eor  x15, x26, x15, ror #8
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x19, x27, x19, ror #28
    sub      v9.4s, v1.4s, v17.4s
    eor  x16, x28, x16, ror #2
    mla      v6.4s, v28.4s, v31.4s
    eor  x20, x29, x20, ror #55
    mul      v1.4s, v8.4s, v24.s[2]
    eor  x17, x30, x17, ror #35
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    bic  x26, x6, x8, ror #42
    add      v10.4s, v3.4s, v19.4s
    bic  x27, x9, x6, ror #36
    mla      v22.4s, v29.4s, v31.4s
    bic  x28, x7, x9, ror #54
    mul      v17.4s, v9.4s, v24.s[3]
    bic  x29, x5, x7, ror #6
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    bic  x30, x8, x5, ror #54
    sub      v11.4s, v3.4s, v19.4s
    eor  x5, x26, x5, ror #32
    mla      v1.4s, v26.4s, v31.4s
    eor  x8, x27, x8, ror #14
    mul      v3.4s, v10.4s, v24.s[2]
    eor  x6, x28, x6, ror #26
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x9, x29, x9, ror #60
    add      v8.4s, v5.4s, v21.4s
    eor  x7, x30, x7, ror #60
    mla      v17.4s, v27.4s, v31.4s
    bic  x26, x22, x24, ror #61
    mul      v19.4s, v11.4s, v24.s[3]
    bic  x27, x25, x22, ror #54
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    bic  x28, x23, x25
    sub      v9.4s, v5.4s, v21.4s
    bic  x29, x21, x23, ror #24
    mla      v3.4s, v28.4s, v31.4s
    bic  x30, x24, x21, ror #53
    mul      v5.4s, v8.4s, v24.s[2]
    eor  x21, x26, x21, ror #50
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x24, x27, x24, ror #51
    add      v10.4s, v7.4s, v23.4s
    eor  x22, x28, x22, ror #54
    mla      v19.4s, v29.4s, v31.4s
    eor  x25, x29, x25, ror #24
    mul      v21.4s, v9.4s, v24.s[3]
    eor  x23, x30, x23, ror #13
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    bic  x26, x11, x13, ror #37
    sub      v11.4s, v7.4s, v23.4s
    bic  x27, x14, x11, ror #46
    mla      v5.4s, v26.4s, v31.4s
    bic  x28, x12, x14, ror #48
    mul      v7.4s, v10.4s, v24.s[2]
    bic  x29, x10, x12, ror #45
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x30, x13, x10, ror #16
    mla      v21.4s, v27.4s, v31.4s
    eor  x10, x26, x10, ror #53
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x13, x27, x13, ror #19
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x11, x28, x11, ror #30
    mla      v7.4s, v28.4s, v31.4s
    eor  x14, x29, x14, ror #29
    mla      v23.4s, v29.4s, v31.4s
    eor  x12, x30, x12, ror #61
    ldr      x26, [sp, #144]
    str      q0, [x26, #0]
    str      q16, [x26, #512]
    str      q2, [x26, #128]
    str      q18, [x26, #640]
    str      q4, [x26, #256]
    str      q20, [x26, #768]
    str      q6, [x26, #384]
    str      q22, [x26, #896]
    str      q1, [x26, #64]
    str      q17, [x26, #576]
    str      q3, [x26, #192]
    str      q19, [x26, #704]
    str      q5, [x26, #320]
    str      q21, [x26, #832]
    str      q7, [x26, #448]
    str      q23, [x26, #960]
    add      x26, x26, #16
    str      x26, [sp, #144]
    /* Pass 2 iter 1 + Keccak rounds 18, 19 */
    ldp      x26, x27, [sp, #144]
    ldp      q24, q25, [x27, #0]
    ldr      q0,  [x26, #0]
    ldr      q1,  [x26, #64]
    ldr      q2,  [x26, #128]
    ldr      q3,  [x26, #192]
    ldr      q4,  [x26, #256]
    ldr      q5,  [x26, #320]
    ldr      q6,  [x26, #384]
    ldr      q7,  [x26, #448]
    ldr      q16, [x26, #512]
    ldr      q17, [x26, #576]
    ldr      q18, [x26, #640]
    ldr      q19, [x26, #704]
    ldr      q20, [x26, #768]
    ldr      q21, [x26, #832]
    ldr      q22, [x26, #896]
    ldr      q23, [x26, #960]
    eor  x26, x15, x5, ror #11
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x3, x19, ror #48
    eor  x28, x1, x16, ror #29
    add      v0.4s, v0.4s, v1.4s
    eor  x29, x4, x20, ror #5
    eor  x30, x2, x17, ror #27
    eor  x26, x26, x21, ror #34
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x8, ror #24
    eor  x28, x28, x6, ror #16
    add      v2.4s, v2.4s, v3.4s
    eor  x29, x29, x9, ror #40
    eor  x30, x30, x7, ror #53
    eor  x26, x26, x10, ror #8
    mul      v1.4s, v8.4s, v24.s[0]
    eor  x27, x27, x24, ror #29
    eor  x28, x28, x22, ror #11
    eor  x29, x29, x25, ror #17
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x30, x30, x23, ror #31
    eor  x26, x26, x0, ror #16
    sub      v10.4s, v4.4s, v5.4s
    eor  x27, x27, x13, ror #11
    eor  x28, x28, x11, ror #9
    eor  x29, x29, x14, ror #58
    add      v4.4s, v4.4s, v5.4s
    eor  x30, x30, x12, ror #45
    str  x26, [sp, #128]
    mul      v3.4s, v9.4s, v24.s[1]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x15, x26, x15
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x5, x26, x5, ror #11
    eor  x21, x26, x21, ror #34
    eor  x10, x26, x10, ror #8
    sub      v11.4s, v6.4s, v7.4s
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    add      v6.4s, v6.4s, v7.4s
    eor  x1, x26, x1, ror #18
    eor  x16, x26, x16, ror #47
    eor  x6, x26, x6, ror #34
    mla      v1.4s, v26.4s, v31.4s
    eor  x22, x26, x22, ror #29
    eor  x11, x26, x11, ror #27
    mul      v5.4s, v10.4s, v24.s[2]
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x3, x26, x3, ror #15
    eor  x2, x29, x2, ror #61
    eor  x4, x30, x4, ror #34
    sub      v8.4s, v16.4s, v17.4s
    eor  x19, x26, x19, ror #63
    eor  x17, x29, x17, ror #24
    add      v16.4s, v16.4s, v17.4s
    eor  x20, x30, x20, ror #39
    eor  x8, x26, x8, ror #39
    eor  x7, x29, x7, ror #50
    mla      v3.4s, v27.4s, v31.4s
    eor  x9, x30, x9, ror #10
    eor  x24, x26, x24, ror #44
    mul      v7.4s, v11.4s, v24.s[3]
    eor  x23, x29, x23, ror #28
    eor  x25, x30, x25, ror #51
    eor  x13, x26, x13, ror #26
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x12, x29, x12, ror #42
    eor  x14, x30, x14, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #32]
    bic  x26, x6, x19, ror #48
    sub      v9.4s, v18.4s, v19.4s
    bic  x27, x25, x6, ror #24
    add      v18.4s, v18.4s, v19.4s
    bic  x28, x12, x25, ror #23
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x0, x12, ror #53
    mul      v17.4s, v8.4s, v24.s[0]
    bic  x30, x19, x0, ror #44
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x0, x26, x0, ror #28
    sub      v10.4s, v20.4s, v21.4s
    eor  x19, x27, x19, ror #8
    add      v20.4s, v20.4s, v21.4s
    eor  x6, x28, x6, ror #47
    mla      v7.4s, v29.4s, v31.4s
    eor  x25, x29, x25, ror #12
    mul      v19.4s, v9.4s, v24.s[1]
    eor  x12, x30, x12, ror #33
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    movz x26, #0x800a
    sub      v11.4s, v22.4s, v23.4s
    eor  x0, x0, x26, ror #3
    bic  x26, x5, x17, ror #50
    add      v22.4s, v22.4s, v23.4s
    bic  x27, x24, x5, ror #42
    mla      v17.4s, v26.4s, v31.4s
    bic  x28, x11, x24, ror #1
    mul      v21.4s, v10.4s, v24.s[2]
    bic  x29, x4, x11, ror #13
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x30, x17, x4, ror #22
    sub      v8.4s, v0.4s, v2.4s
    eor  x4, x26, x4, ror #8
    add      v0.4s, v0.4s, v2.4s
    eor  x17, x27, x17, ror #28
    mla      v19.4s, v27.4s, v31.4s
    eor  x5, x28, x5, ror #43
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x24, x29, x24, ror #14
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x11, x30, x11, ror #35
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x9, x16, ror #1
    sub      v9.4s, v1.4s, v3.4s
    add      v1.4s, v1.4s, v3.4s
    bic  x27, x23, x9, ror #13
    mla      v21.4s, v28.4s, v31.4s
    bic  x28, x10, x23, ror #13
    mul      v2.4s, v8.4s, v24.s[0]
    bic  x29, x3, x10, ror #47
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    sub      v10.4s, v4.4s, v6.4s
    bic  x30, x16, x3, ror #54
    add      v4.4s, v4.4s, v6.4s
    eor  x3, x26, x3, ror #55
    mla      v23.4s, v29.4s, v31.4s
    eor  x16, x27, x16, ror #14
    mul      v3.4s, v9.4s, v24.s[0]
    sqrdmulh v27.4s, v9.4s, v25.s[0]
    eor  x9, x28, x9, ror #26
    sub      v11.4s, v5.4s, v7.4s
    eor  x23, x29, x23, ror #60
    add      v5.4s, v5.4s, v7.4s
    eor  x10, x30, x10, ror #37
    mla      v2.4s, v26.4s, v31.4s
    bic  x26, x8, x15, ror #38
    mul      v6.4s, v10.4s, v24.s[1]
    sqrdmulh v28.4s, v10.4s, v25.s[1]
    bic  x27, x22, x8, ror #54
    sub      v8.4s, v16.4s, v18.4s
    bic  x28, x14, x22, ror #23
    add      v16.4s, v16.4s, v18.4s
    bic  x29, x2, x14, ror #1
    mla      v3.4s, v27.4s, v31.4s
    mul      v7.4s, v11.4s, v24.s[1]
    bic  x30, x15, x2, ror #12
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x2, x26, x2, ror #50
    sub      v9.4s, v17.4s, v19.4s
    eor  x15, x27, x15, ror #28
    add      v17.4s, v17.4s, v19.4s
    mla      v6.4s, v28.4s, v31.4s
    eor  x8, x28, x8, ror #13
    mul      v18.4s, v8.4s, v24.s[2]
    eor  x22, x29, x22, ror #24
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x14, x30, x14, ror #13
    sub      v10.4s, v20.4s, v22.4s
    bic  x26, x7, x20, ror #14
    add      v20.4s, v20.4s, v22.4s
    mla      v7.4s, v29.4s, v31.4s
    bic  x27, x21, x7, ror #5
    mul      v19.4s, v9.4s, v24.s[2]
    bic  x28, x13, x21, ror #25
    sqrdmulh v27.4s, v9.4s, v25.s[2]
    sub      v11.4s, v21.4s, v23.4s
    bic  x29, x1, x13, ror #45
    add      v21.4s, v21.4s, v23.4s
    bic  x30, x20, x1, ror #39
    mla      v18.4s, v26.4s, v31.4s
    eor  x1, x26, x1, ror #53
    mul      v22.4s, v10.4s, v24.s[3]
    sqrdmulh v28.4s, v10.4s, v25.s[3]
    eor  x20, x27, x20, ror #19
    sub      v8.4s, v0.4s, v4.4s
    eor  x7, x28, x7, ror #30
    add      v0.4s, v0.4s, v4.4s
    mla      v19.4s, v27.4s, v31.4s
    eor  x21, x29, x21, ror #6
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x13, x30, x13, ror #20
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #96]
    eor  x26, x4, x3, ror #11
    sub      v9.4s, v16.4s, v20.4s
    eor  x27, x19, x17, ror #7
    add      v16.4s, v16.4s, v20.4s
    eor  x28, x6, x5, ror #29
    mla      v22.4s, v28.4s, v31.4s
    eor  x29, x25, x24, ror #5
    mul      v4.4s, v8.4s, v24.s[0]
    eor  x30, x12, x11, ror #27
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x26, x26, x2, ror #57
    sub      v10.4s, v2.4s, v6.4s
    eor  x27, x27, x16, ror #47
    add      v2.4s, v2.4s, v6.4s
    eor  x28, x28, x9, ror #57
    mla      v23.4s, v29.4s, v31.4s
    eor  x29, x29, x23, ror #63
    mul      v20.4s, v9.4s, v24.s[1]
    eor  x30, x30, x10, ror #53
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x26, x26, x1, ror #31
    sub      v11.4s, v18.4s, v22.4s
    eor  x27, x27, x15, ror #52
    add      v18.4s, v18.4s, v22.4s
    eor  x28, x28, x8, ror #52
    mla      v4.4s, v26.4s, v31.4s
    eor  x29, x29, x22, ror #40
    mul      v6.4s, v10.4s, v24.s[0]
    eor  x30, x30, x14, ror #8
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x26, x26, x0, ror #39
    sub      v8.4s, v1.4s, v5.4s
    eor  x27, x27, x20, ror #11
    add      v1.4s, v1.4s, v5.4s
    eor  x28, x28, x7, ror #9
    mla      v20.4s, v27.4s, v31.4s
    eor  x29, x29, x21, ror #17
    mul      v22.4s, v11.4s, v24.s[1]
    eor  x30, x30, x13, ror #22
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    str  x26, [sp, #128]
    sub      v9.4s, v17.4s, v21.4s
    eor  x26, x30, x27, ror #55
    add      v17.4s, v17.4s, v21.4s
    eor  x0, x26, x0, ror #16
    mla      v6.4s, v28.4s, v31.4s
    eor  x4, x26, x4, ror #41
    mul      v5.4s, v8.4s, v24.s[0]
    eor  x3, x26, x3, ror #52
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x2, x26, x2, ror #34
    sub      v10.4s, v3.4s, v7.4s
    eor  x1, x26, x1, ror #8
    add      v3.4s, v3.4s, v7.4s
    eor  x26, x27, x29, ror #51
    mla      v22.4s, v29.4s, v31.4s
    ldr  x27, [sp, #128]
    mul      v21.4s, v9.4s, v24.s[1]
    eor  x6, x26, x6, ror #41
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x5, x26, x5, ror #6
    sub      v11.4s, v19.4s, v23.4s
    eor  x9, x26, x9, ror #34
    add      v19.4s, v19.4s, v23.4s
    eor  x8, x26, x8, ror #29
    mla      v5.4s, v26.4s, v31.4s
    eor  x7, x26, x7, ror #50
    mul      v7.4s, v10.4s, v24.s[0]
    eor  x26, x27, x28, ror #55
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x29, x29, x27, ror #60
    add      v8.4s, v0.4s, v16.4s
    eor  x30, x28, x30, ror #30
    mla      v21.4s, v27.4s, v31.4s
    eor  x19, x26, x19, ror #15
    mul      v23.4s, v11.4s, v24.s[1]
    eor  x12, x29, x12, ror #20
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x25, x30, x25, ror #11
    sub      v9.4s, v0.4s, v16.4s
    eor  x17, x26, x17, ror #22
    mla      v7.4s, v28.4s, v31.4s
    eor  x11, x29, x11, ror #47
    mul      v0.4s, v8.4s, v24.s[2]
    eor  x24, x30, x24, ror #16
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x16, x26, x16, ror #62
    add      v10.4s, v2.4s, v18.4s
    eor  x10, x29, x10, ror #9
    mla      v23.4s, v29.4s, v31.4s
    eor  x23, x30, x23, ror #10
    mul      v16.4s, v9.4s, v24.s[3]
    eor  x15, x26, x15, ror #3
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    eor  x14, x29, x14, ror #28
    sub      v11.4s, v2.4s, v18.4s
    eor  x22, x30, x22, ror #51
    mla      v0.4s, v26.4s, v31.4s
    eor  x20, x26, x20, ror #26
    mul      v2.4s, v10.4s, v24.s[2]
    eor  x13, x29, x13, ror #42
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x21, x30, x21, ror #28
    bic  x26, x9, x17, ror #48
    add      v8.4s, v4.4s, v20.4s
    bic  x27, x22, x9, ror #1
    mla      v16.4s, v27.4s, v31.4s
    bic  x28, x13, x22, ror #46
    mul      v18.4s, v11.4s, v24.s[3]
    bic  x29, x0, x13, ror #30
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    bic  x30, x17, x0, ror #3
    sub      v9.4s, v4.4s, v20.4s
    eor  x0, x26, x0, ror #51
    mla      v2.4s, v28.4s, v31.4s
    eor  x17, x27, x17, ror #49
    mul      v4.4s, v8.4s, v24.s[2]
    eor  x9, x28, x9, ror #47
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x22, x29, x22, ror #12
    add      v10.4s, v6.4s, v22.4s
    eor  x13, x30, x13, ror #33
    mla      v18.4s, v29.4s, v31.4s
    movz x26, #0xa
    mul      v20.4s, v9.4s, v24.s[3]
    movk x26, #0x8000, lsl #16
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    movk x26, #0x8000, lsl #48
    sub      v11.4s, v6.4s, v22.4s
    eor  x0, x0, x26, ror #6
    mla      v4.4s, v26.4s, v31.4s
    bic  x26, x3, x11, ror #27
    mul      v6.4s, v10.4s, v24.s[2]
    bic  x27, x15, x3, ror #1
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x28, x7, x15, ror #1
    add      v8.4s, v1.4s, v17.4s
    bic  x29, x25, x7, ror #54
    mla      v20.4s, v27.4s, v31.4s
    bic  x30, x11, x25, ror #45
    mul      v22.4s, v11.4s, v24.s[3]
    eor  x25, x26, x25, ror #8
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x11, x27, x11, ror #28
    sub      v9.4s, v1.4s, v17.4s
    eor  x3, x28, x3, ror #2
    mla      v6.4s, v28.4s, v31.4s
    eor  x15, x29, x15, ror #55
    mul      v1.4s, v8.4s, v24.s[2]
    eor  x7, x30, x7, ror #35
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    bic  x26, x23, x5, ror #42
    add      v10.4s, v3.4s, v19.4s
    bic  x27, x14, x23, ror #36
    mla      v22.4s, v29.4s, v31.4s
    bic  x28, x1, x14, ror #54
    mul      v17.4s, v9.4s, v24.s[3]
    bic  x29, x19, x1, ror #6
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    bic  x30, x5, x19, ror #54
    sub      v11.4s, v3.4s, v19.4s
    eor  x19, x26, x19, ror #32
    mla      v1.4s, v26.4s, v31.4s
    eor  x5, x27, x5, ror #14
    mul      v3.4s, v10.4s, v24.s[2]
    eor  x23, x28, x23, ror #26
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x14, x29, x14, ror #60
    add      v8.4s, v5.4s, v21.4s
    eor  x1, x30, x1, ror #60
    mla      v17.4s, v27.4s, v31.4s
    bic  x26, x16, x4, ror #61
    mul      v19.4s, v11.4s, v24.s[3]
    bic  x27, x8, x16, ror #54
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    bic  x28, x21, x8
    sub      v9.4s, v5.4s, v21.4s
    bic  x29, x12, x21, ror #24
    mla      v3.4s, v28.4s, v31.4s
    bic  x30, x4, x12, ror #53
    mul      v5.4s, v8.4s, v24.s[2]
    eor  x12, x26, x12, ror #50
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x4, x27, x4, ror #51
    add      v10.4s, v7.4s, v23.4s
    eor  x16, x28, x16, ror #54
    mla      v19.4s, v29.4s, v31.4s
    eor  x8, x29, x8, ror #24
    mul      v21.4s, v9.4s, v24.s[3]
    eor  x21, x30, x21, ror #13
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    bic  x26, x10, x24, ror #37
    sub      v11.4s, v7.4s, v23.4s
    bic  x27, x2, x10, ror #46
    mla      v5.4s, v26.4s, v31.4s
    bic  x28, x20, x2, ror #48
    mul      v7.4s, v10.4s, v24.s[2]
    bic  x29, x6, x20, ror #45
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x30, x24, x6, ror #16
    mla      v21.4s, v27.4s, v31.4s
    eor  x6, x26, x6, ror #53
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x24, x27, x24, ror #19
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x10, x28, x10, ror #30
    mla      v7.4s, v28.4s, v31.4s
    eor  x2, x29, x2, ror #29
    mla      v23.4s, v29.4s, v31.4s
    eor  x20, x30, x20, ror #61
    ldr      x26, [sp, #144]
    str      q0, [x26, #0]
    str      q16, [x26, #512]
    str      q2, [x26, #128]
    str      q18, [x26, #640]
    str      q4, [x26, #256]
    str      q20, [x26, #768]
    str      q6, [x26, #384]
    str      q22, [x26, #896]
    str      q1, [x26, #64]
    str      q17, [x26, #576]
    str      q3, [x26, #192]
    str      q19, [x26, #704]
    str      q5, [x26, #320]
    str      q21, [x26, #832]
    str      q7, [x26, #448]
    str      q23, [x26, #960]
    add      x26, x26, #16
    str      x26, [sp, #144]
    /* Pass 2 iter 2 + Keccak rounds 20, 21 */
    ldp      x26, x27, [sp, #144]
    ldp      q24, q25, [x27, #0]
    ldr      q0,  [x26, #0]
    ldr      q1,  [x26, #64]
    ldr      q2,  [x26, #128]
    ldr      q3,  [x26, #192]
    ldr      q4,  [x26, #256]
    ldr      q5,  [x26, #320]
    ldr      q6,  [x26, #384]
    ldr      q7,  [x26, #448]
    ldr      q16, [x26, #512]
    ldr      q17, [x26, #576]
    ldr      q18, [x26, #640]
    ldr      q19, [x26, #704]
    ldr      q20, [x26, #768]
    ldr      q21, [x26, #832]
    ldr      q22, [x26, #896]
    ldr      q23, [x26, #960]
    eor  x26, x25, x19, ror #11
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x17, x11, ror #48
    eor  x28, x9, x3, ror #29
    add      v0.4s, v0.4s, v1.4s
    eor  x29, x22, x15, ror #5
    eor  x30, x13, x7, ror #27
    eor  x26, x26, x12, ror #34
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x5, ror #24
    eor  x28, x28, x23, ror #16
    add      v2.4s, v2.4s, v3.4s
    eor  x29, x29, x14, ror #40
    eor  x30, x30, x1, ror #53
    eor  x26, x26, x6, ror #8
    mul      v1.4s, v8.4s, v24.s[0]
    eor  x27, x27, x4, ror #29
    eor  x28, x28, x16, ror #11
    eor  x29, x29, x8, ror #17
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x30, x30, x21, ror #31
    eor  x26, x26, x0, ror #16
    sub      v10.4s, v4.4s, v5.4s
    eor  x27, x27, x24, ror #11
    eor  x28, x28, x10, ror #9
    eor  x29, x29, x2, ror #58
    add      v4.4s, v4.4s, v5.4s
    eor  x30, x30, x20, ror #45
    str  x26, [sp, #128]
    mul      v3.4s, v9.4s, v24.s[1]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x25, x26, x25
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x19, x26, x19, ror #11
    eor  x12, x26, x12, ror #34
    eor  x6, x26, x6, ror #8
    sub      v11.4s, v6.4s, v7.4s
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    add      v6.4s, v6.4s, v7.4s
    eor  x9, x26, x9, ror #18
    eor  x3, x26, x3, ror #47
    eor  x23, x26, x23, ror #34
    mla      v1.4s, v26.4s, v31.4s
    eor  x16, x26, x16, ror #29
    eor  x10, x26, x10, ror #27
    mul      v5.4s, v10.4s, v24.s[2]
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x17, x26, x17, ror #15
    eor  x13, x29, x13, ror #61
    eor  x22, x30, x22, ror #34
    sub      v8.4s, v16.4s, v17.4s
    eor  x11, x26, x11, ror #63
    eor  x7, x29, x7, ror #24
    add      v16.4s, v16.4s, v17.4s
    eor  x15, x30, x15, ror #39
    eor  x5, x26, x5, ror #39
    eor  x1, x29, x1, ror #50
    mla      v3.4s, v27.4s, v31.4s
    eor  x14, x30, x14, ror #10
    eor  x4, x26, x4, ror #44
    mul      v7.4s, v11.4s, v24.s[3]
    eor  x21, x29, x21, ror #28
    eor  x8, x30, x8, ror #51
    eor  x24, x26, x24, ror #26
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x20, x29, x20, ror #42
    eor  x2, x30, x2, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #32]
    bic  x26, x23, x11, ror #48
    sub      v9.4s, v18.4s, v19.4s
    bic  x27, x8, x23, ror #24
    add      v18.4s, v18.4s, v19.4s
    bic  x28, x20, x8, ror #23
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x0, x20, ror #53
    mul      v17.4s, v8.4s, v24.s[0]
    bic  x30, x11, x0, ror #44
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x0, x26, x0, ror #28
    sub      v10.4s, v20.4s, v21.4s
    eor  x11, x27, x11, ror #8
    eor  x23, x28, x23, ror #47
    add      v20.4s, v20.4s, v21.4s
    eor  x8, x29, x8, ror #12
    mla      v7.4s, v29.4s, v31.4s
    eor  x20, x30, x20, ror #33
    mul      v19.4s, v9.4s, v24.s[1]
    movz x26, #0x8081
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    movk x26, #0x8000, lsl #16
    sub      v11.4s, v22.4s, v23.4s
    movk x26, #0x8000, lsl #48
    add      v22.4s, v22.4s, v23.4s
    eor  x0, x0, x26, ror #50
    bic  x26, x19, x7, ror #50
    mla      v17.4s, v26.4s, v31.4s
    bic  x27, x4, x19, ror #42
    mul      v21.4s, v10.4s, v24.s[2]
    bic  x28, x10, x4, ror #1
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x29, x22, x10, ror #13
    sub      v8.4s, v0.4s, v2.4s
    bic  x30, x7, x22, ror #22
    eor  x22, x26, x22, ror #8
    add      v0.4s, v0.4s, v2.4s
    eor  x7, x27, x7, ror #28
    mla      v19.4s, v27.4s, v31.4s
    eor  x19, x28, x19, ror #43
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x4, x29, x4, ror #14
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x10, x30, x10, ror #35
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x14, x3, ror #1
    sub      v9.4s, v1.4s, v3.4s
    add      v1.4s, v1.4s, v3.4s
    bic  x27, x21, x14, ror #13
    mla      v21.4s, v28.4s, v31.4s
    bic  x28, x6, x21, ror #13
    mul      v2.4s, v8.4s, v24.s[0]
    bic  x29, x17, x6, ror #47
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    sub      v10.4s, v4.4s, v6.4s
    bic  x30, x3, x17, ror #54
    add      v4.4s, v4.4s, v6.4s
    eor  x17, x26, x17, ror #55
    mla      v23.4s, v29.4s, v31.4s
    eor  x3, x27, x3, ror #14
    mul      v3.4s, v9.4s, v24.s[0]
    sqrdmulh v27.4s, v9.4s, v25.s[0]
    eor  x14, x28, x14, ror #26
    sub      v11.4s, v5.4s, v7.4s
    eor  x21, x29, x21, ror #60
    add      v5.4s, v5.4s, v7.4s
    eor  x6, x30, x6, ror #37
    mla      v2.4s, v26.4s, v31.4s
    bic  x26, x5, x25, ror #38
    mul      v6.4s, v10.4s, v24.s[1]
    sqrdmulh v28.4s, v10.4s, v25.s[1]
    bic  x27, x16, x5, ror #54
    sub      v8.4s, v16.4s, v18.4s
    bic  x28, x2, x16, ror #23
    add      v16.4s, v16.4s, v18.4s
    bic  x29, x13, x2, ror #1
    mla      v3.4s, v27.4s, v31.4s
    mul      v7.4s, v11.4s, v24.s[1]
    bic  x30, x25, x13, ror #12
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x13, x26, x13, ror #50
    sub      v9.4s, v17.4s, v19.4s
    eor  x25, x27, x25, ror #28
    add      v17.4s, v17.4s, v19.4s
    mla      v6.4s, v28.4s, v31.4s
    eor  x5, x28, x5, ror #13
    mul      v18.4s, v8.4s, v24.s[2]
    eor  x16, x29, x16, ror #24
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x2, x30, x2, ror #13
    sub      v10.4s, v20.4s, v22.4s
    bic  x26, x1, x15, ror #14
    add      v20.4s, v20.4s, v22.4s
    mla      v7.4s, v29.4s, v31.4s
    bic  x27, x12, x1, ror #5
    mul      v19.4s, v9.4s, v24.s[2]
    bic  x28, x24, x12, ror #25
    sqrdmulh v27.4s, v9.4s, v25.s[2]
    sub      v11.4s, v21.4s, v23.4s
    bic  x29, x9, x24, ror #45
    add      v21.4s, v21.4s, v23.4s
    bic  x30, x15, x9, ror #39
    mla      v18.4s, v26.4s, v31.4s
    eor  x9, x26, x9, ror #53
    mul      v22.4s, v10.4s, v24.s[3]
    sqrdmulh v28.4s, v10.4s, v25.s[3]
    eor  x15, x27, x15, ror #19
    sub      v8.4s, v0.4s, v4.4s
    eor  x1, x28, x1, ror #30
    add      v0.4s, v0.4s, v4.4s
    mla      v19.4s, v27.4s, v31.4s
    eor  x12, x29, x12, ror #6
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x24, x30, x24, ror #20
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #96]
    eor  x26, x22, x17, ror #11
    sub      v9.4s, v16.4s, v20.4s
    eor  x27, x11, x7, ror #7
    add      v16.4s, v16.4s, v20.4s
    eor  x28, x23, x19, ror #29
    mla      v22.4s, v28.4s, v31.4s
    eor  x29, x8, x4, ror #5
    mul      v4.4s, v8.4s, v24.s[0]
    eor  x30, x20, x10, ror #27
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x26, x26, x13, ror #57
    sub      v10.4s, v2.4s, v6.4s
    eor  x27, x27, x3, ror #47
    add      v2.4s, v2.4s, v6.4s
    eor  x28, x28, x14, ror #57
    mla      v23.4s, v29.4s, v31.4s
    eor  x29, x29, x21, ror #63
    mul      v20.4s, v9.4s, v24.s[1]
    eor  x30, x30, x6, ror #53
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x26, x26, x9, ror #31
    sub      v11.4s, v18.4s, v22.4s
    eor  x27, x27, x25, ror #52
    add      v18.4s, v18.4s, v22.4s
    eor  x28, x28, x5, ror #52
    mla      v4.4s, v26.4s, v31.4s
    eor  x29, x29, x16, ror #40
    mul      v6.4s, v10.4s, v24.s[0]
    eor  x30, x30, x2, ror #8
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x26, x26, x0, ror #39
    sub      v8.4s, v1.4s, v5.4s
    eor  x27, x27, x15, ror #11
    add      v1.4s, v1.4s, v5.4s
    eor  x28, x28, x1, ror #9
    mla      v20.4s, v27.4s, v31.4s
    eor  x29, x29, x12, ror #17
    mul      v22.4s, v11.4s, v24.s[1]
    eor  x30, x30, x24, ror #22
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    str  x26, [sp, #128]
    sub      v9.4s, v17.4s, v21.4s
    eor  x26, x30, x27, ror #55
    add      v17.4s, v17.4s, v21.4s
    eor  x0, x26, x0, ror #16
    mla      v6.4s, v28.4s, v31.4s
    eor  x22, x26, x22, ror #41
    mul      v5.4s, v8.4s, v24.s[0]
    eor  x17, x26, x17, ror #52
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x13, x26, x13, ror #34
    sub      v10.4s, v3.4s, v7.4s
    eor  x9, x26, x9, ror #8
    add      v3.4s, v3.4s, v7.4s
    eor  x26, x27, x29, ror #51
    mla      v22.4s, v29.4s, v31.4s
    ldr  x27, [sp, #128]
    mul      v21.4s, v9.4s, v24.s[1]
    eor  x23, x26, x23, ror #41
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x19, x26, x19, ror #6
    sub      v11.4s, v19.4s, v23.4s
    eor  x14, x26, x14, ror #34
    add      v19.4s, v19.4s, v23.4s
    eor  x5, x26, x5, ror #29
    mla      v5.4s, v26.4s, v31.4s
    eor  x1, x26, x1, ror #50
    mul      v7.4s, v10.4s, v24.s[0]
    eor  x26, x27, x28, ror #55
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x29, x29, x27, ror #60
    add      v8.4s, v0.4s, v16.4s
    eor  x30, x28, x30, ror #30
    mla      v21.4s, v27.4s, v31.4s
    eor  x11, x26, x11, ror #15
    mul      v23.4s, v11.4s, v24.s[1]
    eor  x20, x29, x20, ror #20
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x8, x30, x8, ror #11
    sub      v9.4s, v0.4s, v16.4s
    eor  x7, x26, x7, ror #22
    mla      v7.4s, v28.4s, v31.4s
    eor  x10, x29, x10, ror #47
    mul      v0.4s, v8.4s, v24.s[2]
    eor  x4, x30, x4, ror #16
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x3, x26, x3, ror #62
    add      v10.4s, v2.4s, v18.4s
    eor  x6, x29, x6, ror #9
    mla      v23.4s, v29.4s, v31.4s
    eor  x21, x30, x21, ror #10
    mul      v16.4s, v9.4s, v24.s[3]
    eor  x25, x26, x25, ror #3
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    eor  x2, x29, x2, ror #28
    sub      v11.4s, v2.4s, v18.4s
    eor  x16, x30, x16, ror #51
    mla      v0.4s, v26.4s, v31.4s
    eor  x15, x26, x15, ror #26
    mul      v2.4s, v10.4s, v24.s[2]
    eor  x24, x29, x24, ror #42
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x12, x30, x12, ror #28
    add      v8.4s, v4.4s, v20.4s
    bic  x26, x14, x7, ror #48
    mla      v16.4s, v27.4s, v31.4s
    bic  x27, x16, x14, ror #1
    mul      v18.4s, v11.4s, v24.s[3]
    bic  x28, x24, x16, ror #46
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    bic  x29, x0, x24, ror #30
    sub      v9.4s, v4.4s, v20.4s
    bic  x30, x7, x0, ror #3
    mla      v2.4s, v28.4s, v31.4s
    eor  x0, x26, x0, ror #51
    mul      v4.4s, v8.4s, v24.s[2]
    eor  x7, x27, x7, ror #49
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x14, x28, x14, ror #47
    add      v10.4s, v6.4s, v22.4s
    eor  x16, x29, x16, ror #12
    mla      v18.4s, v29.4s, v31.4s
    eor  x24, x30, x24, ror #33
    mul      v20.4s, v9.4s, v24.s[3]
    movz x26, #0x8080
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    movk x26, #0x8000, lsl #48
    sub      v11.4s, v6.4s, v22.4s
    eor  x0, x0, x26, ror #53
    mla      v4.4s, v26.4s, v31.4s
    bic  x26, x17, x10, ror #27
    mul      v6.4s, v10.4s, v24.s[2]
    bic  x27, x25, x17, ror #1
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x28, x1, x25, ror #1
    add      v8.4s, v1.4s, v17.4s
    bic  x29, x8, x1, ror #54
    mla      v20.4s, v27.4s, v31.4s
    bic  x30, x10, x8, ror #45
    mul      v22.4s, v11.4s, v24.s[3]
    eor  x8, x26, x8, ror #8
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x10, x27, x10, ror #28
    sub      v9.4s, v1.4s, v17.4s
    eor  x17, x28, x17, ror #2
    mla      v6.4s, v28.4s, v31.4s
    eor  x25, x29, x25, ror #55
    mul      v1.4s, v8.4s, v24.s[2]
    eor  x1, x30, x1, ror #35
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    bic  x26, x21, x19, ror #42
    add      v10.4s, v3.4s, v19.4s
    bic  x27, x2, x21, ror #36
    mla      v22.4s, v29.4s, v31.4s
    bic  x28, x9, x2, ror #54
    mul      v17.4s, v9.4s, v24.s[3]
    bic  x29, x11, x9, ror #6
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    bic  x30, x19, x11, ror #54
    sub      v11.4s, v3.4s, v19.4s
    eor  x11, x26, x11, ror #32
    mla      v1.4s, v26.4s, v31.4s
    eor  x19, x27, x19, ror #14
    mul      v3.4s, v10.4s, v24.s[2]
    eor  x21, x28, x21, ror #26
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x2, x29, x2, ror #60
    add      v8.4s, v5.4s, v21.4s
    eor  x9, x30, x9, ror #60
    mla      v17.4s, v27.4s, v31.4s
    bic  x26, x3, x22, ror #61
    mul      v19.4s, v11.4s, v24.s[3]
    bic  x27, x5, x3, ror #54
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    bic  x28, x12, x5
    sub      v9.4s, v5.4s, v21.4s
    bic  x29, x20, x12, ror #24
    mla      v3.4s, v28.4s, v31.4s
    bic  x30, x22, x20, ror #53
    mul      v5.4s, v8.4s, v24.s[2]
    eor  x20, x26, x20, ror #50
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x22, x27, x22, ror #51
    add      v10.4s, v7.4s, v23.4s
    eor  x3, x28, x3, ror #54
    mla      v19.4s, v29.4s, v31.4s
    eor  x5, x29, x5, ror #24
    mul      v21.4s, v9.4s, v24.s[3]
    eor  x12, x30, x12, ror #13
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    bic  x26, x6, x4, ror #37
    sub      v11.4s, v7.4s, v23.4s
    bic  x27, x13, x6, ror #46
    mla      v5.4s, v26.4s, v31.4s
    bic  x28, x15, x13, ror #48
    mul      v7.4s, v10.4s, v24.s[2]
    bic  x29, x23, x15, ror #45
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x30, x4, x23, ror #16
    mla      v21.4s, v27.4s, v31.4s
    eor  x23, x26, x23, ror #53
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x4, x27, x4, ror #19
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x6, x28, x6, ror #30
    mla      v7.4s, v28.4s, v31.4s
    eor  x13, x29, x13, ror #29
    mla      v23.4s, v29.4s, v31.4s
    eor  x15, x30, x15, ror #61
    ldr      x26, [sp, #144]
    str      q0, [x26, #0]
    str      q16, [x26, #512]
    str      q2, [x26, #128]
    str      q18, [x26, #640]
    str      q4, [x26, #256]
    str      q20, [x26, #768]
    str      q6, [x26, #384]
    str      q22, [x26, #896]
    str      q1, [x26, #64]
    str      q17, [x26, #576]
    str      q3, [x26, #192]
    str      q19, [x26, #704]
    str      q5, [x26, #320]
    str      q21, [x26, #832]
    str      q7, [x26, #448]
    str      q23, [x26, #960]
    add      x26, x26, #16
    str      x26, [sp, #144]
    /* Pass 2 iter 3 + Keccak rounds 22, 23 */
    ldp      x26, x27, [sp, #144]
    ldp      q24, q25, [x27, #0]
    ldr      q0,  [x26, #0]
    ldr      q1,  [x26, #64]
    ldr      q2,  [x26, #128]
    ldr      q3,  [x26, #192]
    ldr      q4,  [x26, #256]
    ldr      q5,  [x26, #320]
    ldr      q6,  [x26, #384]
    ldr      q7,  [x26, #448]
    ldr      q16, [x26, #512]
    ldr      q17, [x26, #576]
    ldr      q18, [x26, #640]
    ldr      q19, [x26, #704]
    ldr      q20, [x26, #768]
    ldr      q21, [x26, #832]
    ldr      q22, [x26, #896]
    ldr      q23, [x26, #960]
    eor  x26, x8, x11, ror #11
    sub      v8.4s, v0.4s, v1.4s
    eor  x27, x7, x10, ror #48
    eor  x28, x14, x17, ror #29
    add      v0.4s, v0.4s, v1.4s
    eor  x29, x16, x25, ror #5
    eor  x30, x24, x1, ror #27
    eor  x26, x26, x20, ror #34
    sub      v9.4s, v2.4s, v3.4s
    eor  x27, x27, x19, ror #24
    eor  x28, x28, x21, ror #16
    add      v2.4s, v2.4s, v3.4s
    eor  x29, x29, x2, ror #40
    eor  x30, x30, x9, ror #53
    eor  x26, x26, x23, ror #8
    mul      v1.4s, v8.4s, v24.s[0]
    eor  x27, x27, x22, ror #29
    eor  x28, x28, x3, ror #11
    eor  x29, x29, x5, ror #17
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x30, x30, x12, ror #31
    eor  x26, x26, x0, ror #16
    sub      v10.4s, v4.4s, v5.4s
    eor  x27, x27, x4, ror #11
    eor  x28, x28, x6, ror #9
    eor  x29, x29, x13, ror #58
    add      v4.4s, v4.4s, v5.4s
    eor  x30, x30, x15, ror #45
    str  x26, [sp, #128]
    mul      v3.4s, v9.4s, v24.s[1]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x8, x26, x8
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x11, x26, x11, ror #11
    eor  x20, x26, x20, ror #34
    eor  x23, x26, x23, ror #8
    sub      v11.4s, v6.4s, v7.4s
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #128]
    add      v6.4s, v6.4s, v7.4s
    eor  x14, x26, x14, ror #18
    eor  x17, x26, x17, ror #47
    eor  x21, x26, x21, ror #34
    mla      v1.4s, v26.4s, v31.4s
    eor  x3, x26, x3, ror #29
    eor  x6, x26, x6, ror #27
    mul      v5.4s, v10.4s, v24.s[2]
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x7, x26, x7, ror #15
    eor  x24, x29, x24, ror #61
    eor  x16, x30, x16, ror #34
    sub      v8.4s, v16.4s, v17.4s
    eor  x10, x26, x10, ror #63
    eor  x1, x29, x1, ror #24
    add      v16.4s, v16.4s, v17.4s
    eor  x25, x30, x25, ror #39
    eor  x19, x26, x19, ror #39
    eor  x9, x29, x9, ror #50
    mla      v3.4s, v27.4s, v31.4s
    eor  x2, x30, x2, ror #10
    eor  x22, x26, x22, ror #44
    mul      v7.4s, v11.4s, v24.s[3]
    eor  x12, x29, x12, ror #28
    eor  x5, x30, x5, ror #51
    eor  x4, x26, x4, ror #26
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x15, x29, x15, ror #42
    eor  x13, x30, x13, ror #28
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #32]
    bic  x26, x21, x10, ror #48
    sub      v9.4s, v18.4s, v19.4s
    bic  x27, x5, x21, ror #24
    add      v18.4s, v18.4s, v19.4s
    bic  x28, x15, x5, ror #23
    mla      v5.4s, v28.4s, v31.4s
    bic  x29, x0, x15, ror #53
    mul      v17.4s, v8.4s, v24.s[0]
    bic  x30, x10, x0, ror #44
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x0, x26, x0, ror #28
    sub      v10.4s, v20.4s, v21.4s
    eor  x10, x27, x10, ror #8
    eor  x21, x28, x21, ror #47
    add      v20.4s, v20.4s, v21.4s
    eor  x5, x29, x5, ror #12
    mla      v7.4s, v29.4s, v31.4s
    eor  x15, x30, x15, ror #33
    mul      v19.4s, v9.4s, v24.s[1]
    movz x26, #0x1
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    movk x26, #0x8000, lsl #16
    sub      v11.4s, v22.4s, v23.4s
    eor  x0, x0, x26, ror #33
    bic  x26, x11, x1, ror #50
    add      v22.4s, v22.4s, v23.4s
    bic  x27, x22, x11, ror #42
    mla      v17.4s, v26.4s, v31.4s
    bic  x28, x6, x22, ror #1
    mul      v21.4s, v10.4s, v24.s[2]
    bic  x29, x16, x6, ror #13
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x30, x1, x16, ror #22
    sub      v8.4s, v0.4s, v2.4s
    eor  x16, x26, x16, ror #8
    add      v0.4s, v0.4s, v2.4s
    eor  x1, x27, x1, ror #28
    mla      v19.4s, v27.4s, v31.4s
    eor  x11, x28, x11, ror #43
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x22, x29, x22, ror #14
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x6, x30, x6, ror #35
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #64]
    bic  x26, x2, x17, ror #1
    sub      v9.4s, v1.4s, v3.4s
    add      v1.4s, v1.4s, v3.4s
    bic  x27, x12, x2, ror #13
    mla      v21.4s, v28.4s, v31.4s
    bic  x28, x23, x12, ror #13
    mul      v2.4s, v8.4s, v24.s[0]
    bic  x29, x7, x23, ror #47
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    sub      v10.4s, v4.4s, v6.4s
    bic  x30, x17, x7, ror #54
    add      v4.4s, v4.4s, v6.4s
    eor  x7, x26, x7, ror #55
    mla      v23.4s, v29.4s, v31.4s
    eor  x17, x27, x17, ror #14
    mul      v3.4s, v9.4s, v24.s[0]
    sqrdmulh v27.4s, v9.4s, v25.s[0]
    eor  x2, x28, x2, ror #26
    sub      v11.4s, v5.4s, v7.4s
    eor  x12, x29, x12, ror #60
    add      v5.4s, v5.4s, v7.4s
    eor  x23, x30, x23, ror #37
    mla      v2.4s, v26.4s, v31.4s
    bic  x26, x19, x8, ror #38
    mul      v6.4s, v10.4s, v24.s[1]
    sqrdmulh v28.4s, v10.4s, v25.s[1]
    bic  x27, x3, x19, ror #54
    sub      v8.4s, v16.4s, v18.4s
    bic  x28, x13, x3, ror #23
    add      v16.4s, v16.4s, v18.4s
    bic  x29, x24, x13, ror #1
    mla      v3.4s, v27.4s, v31.4s
    mul      v7.4s, v11.4s, v24.s[1]
    bic  x30, x8, x24, ror #12
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x24, x26, x24, ror #50
    sub      v9.4s, v17.4s, v19.4s
    eor  x8, x27, x8, ror #28
    add      v17.4s, v17.4s, v19.4s
    mla      v6.4s, v28.4s, v31.4s
    eor  x19, x28, x19, ror #13
    mul      v18.4s, v8.4s, v24.s[2]
    eor  x3, x29, x3, ror #24
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x13, x30, x13, ror #13
    sub      v10.4s, v20.4s, v22.4s
    bic  x26, x9, x25, ror #14
    add      v20.4s, v20.4s, v22.4s
    mla      v7.4s, v29.4s, v31.4s
    bic  x27, x20, x9, ror #5
    mul      v19.4s, v9.4s, v24.s[2]
    bic  x28, x4, x20, ror #25
    sqrdmulh v27.4s, v9.4s, v25.s[2]
    sub      v11.4s, v21.4s, v23.4s
    bic  x29, x14, x4, ror #45
    add      v21.4s, v21.4s, v23.4s
    bic  x30, x25, x14, ror #39
    mla      v18.4s, v26.4s, v31.4s
    eor  x14, x26, x14, ror #53
    mul      v22.4s, v10.4s, v24.s[3]
    sqrdmulh v28.4s, v10.4s, v25.s[3]
    eor  x25, x27, x25, ror #19
    sub      v8.4s, v0.4s, v4.4s
    eor  x9, x28, x9, ror #30
    add      v0.4s, v0.4s, v4.4s
    mla      v19.4s, v27.4s, v31.4s
    eor  x20, x29, x20, ror #6
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x4, x30, x4, ror #20
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    ldr      x27, [sp, #152]
    ldp      q24, q25, [x27, #96]
    eor  x26, x16, x7, ror #11
    sub      v9.4s, v16.4s, v20.4s
    eor  x27, x10, x1, ror #7
    add      v16.4s, v16.4s, v20.4s
    eor  x28, x21, x11, ror #29
    mla      v22.4s, v28.4s, v31.4s
    eor  x29, x5, x22, ror #5
    mul      v4.4s, v8.4s, v24.s[0]
    eor  x30, x15, x6, ror #27
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x26, x26, x24, ror #57
    sub      v10.4s, v2.4s, v6.4s
    eor  x27, x27, x17, ror #47
    add      v2.4s, v2.4s, v6.4s
    eor  x28, x28, x2, ror #57
    mla      v23.4s, v29.4s, v31.4s
    eor  x29, x29, x12, ror #63
    mul      v20.4s, v9.4s, v24.s[1]
    eor  x30, x30, x23, ror #53
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x26, x26, x14, ror #31
    sub      v11.4s, v18.4s, v22.4s
    eor  x27, x27, x8, ror #52
    add      v18.4s, v18.4s, v22.4s
    eor  x28, x28, x19, ror #52
    mla      v4.4s, v26.4s, v31.4s
    eor  x29, x29, x3, ror #40
    mul      v6.4s, v10.4s, v24.s[0]
    eor  x30, x30, x13, ror #8
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x26, x26, x0, ror #39
    sub      v8.4s, v1.4s, v5.4s
    eor  x27, x27, x25, ror #11
    add      v1.4s, v1.4s, v5.4s
    eor  x28, x28, x9, ror #9
    mla      v20.4s, v27.4s, v31.4s
    eor  x29, x29, x20, ror #17
    mul      v22.4s, v11.4s, v24.s[1]
    eor  x30, x30, x4, ror #22
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    str  x26, [sp, #128]
    sub      v9.4s, v17.4s, v21.4s
    eor  x26, x30, x27, ror #55
    add      v17.4s, v17.4s, v21.4s
    eor  x0, x26, x0, ror #16
    mla      v6.4s, v28.4s, v31.4s
    eor  x16, x26, x16, ror #41
    mul      v5.4s, v8.4s, v24.s[0]
    eor  x7, x26, x7, ror #52
    sqrdmulh v26.4s, v8.4s, v25.s[0]
    eor  x24, x26, x24, ror #34
    sub      v10.4s, v3.4s, v7.4s
    eor  x14, x26, x14, ror #8
    add      v3.4s, v3.4s, v7.4s
    eor  x26, x27, x29, ror #51
    mla      v22.4s, v29.4s, v31.4s
    ldr  x27, [sp, #128]
    mul      v21.4s, v9.4s, v24.s[1]
    eor  x21, x26, x21, ror #41
    sqrdmulh v27.4s, v9.4s, v25.s[1]
    eor  x11, x26, x11, ror #6
    sub      v11.4s, v19.4s, v23.4s
    eor  x2, x26, x2, ror #34
    add      v19.4s, v19.4s, v23.4s
    eor  x19, x26, x19, ror #29
    mla      v5.4s, v26.4s, v31.4s
    eor  x9, x26, x9, ror #50
    mul      v7.4s, v10.4s, v24.s[0]
    eor  x26, x27, x28, ror #55
    sqrdmulh v28.4s, v10.4s, v25.s[0]
    eor  x29, x29, x27, ror #60
    add      v8.4s, v0.4s, v16.4s
    eor  x30, x28, x30, ror #30
    mla      v21.4s, v27.4s, v31.4s
    eor  x10, x26, x10, ror #15
    mul      v23.4s, v11.4s, v24.s[1]
    eor  x15, x29, x15, ror #20
    sqrdmulh v29.4s, v11.4s, v25.s[1]
    eor  x5, x30, x5, ror #11
    sub      v9.4s, v0.4s, v16.4s
    eor  x1, x26, x1, ror #22
    mla      v7.4s, v28.4s, v31.4s
    eor  x6, x29, x6, ror #47
    mul      v0.4s, v8.4s, v24.s[2]
    eor  x22, x30, x22, ror #16
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x17, x26, x17, ror #62
    add      v10.4s, v2.4s, v18.4s
    eor  x23, x29, x23, ror #9
    mla      v23.4s, v29.4s, v31.4s
    eor  x12, x30, x12, ror #10
    mul      v16.4s, v9.4s, v24.s[3]
    eor  x8, x26, x8, ror #3
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    eor  x13, x29, x13, ror #28
    sub      v11.4s, v2.4s, v18.4s
    eor  x3, x30, x3, ror #51
    mla      v0.4s, v26.4s, v31.4s
    eor  x25, x26, x25, ror #26
    mul      v2.4s, v10.4s, v24.s[2]
    eor  x4, x29, x4, ror #42
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x20, x30, x20, ror #28
    bic  x26, x2, x1, ror #48
    add      v8.4s, v4.4s, v20.4s
    bic  x27, x3, x2, ror #1
    mla      v16.4s, v27.4s, v31.4s
    bic  x28, x4, x3, ror #46
    mul      v18.4s, v11.4s, v24.s[3]
    bic  x29, x0, x4, ror #30
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    bic  x30, x1, x0, ror #3
    sub      v9.4s, v4.4s, v20.4s
    eor  x0, x26, x0, ror #51
    mla      v2.4s, v28.4s, v31.4s
    eor  x1, x27, x1, ror #49
    mul      v4.4s, v8.4s, v24.s[2]
    eor  x2, x28, x2, ror #47
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x3, x29, x3, ror #12
    add      v10.4s, v6.4s, v22.4s
    eor  x4, x30, x4, ror #33
    mla      v18.4s, v29.4s, v31.4s
    movz x26, #0x8008
    mul      v20.4s, v9.4s, v24.s[3]
    movk x26, #0x8000, lsl #16
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    movk x26, #0x8000, lsl #48
    sub      v11.4s, v6.4s, v22.4s
    eor  x0, x0, x26, ror #36
    mla      v4.4s, v26.4s, v31.4s
    bic  x26, x7, x6, ror #27
    mul      v6.4s, v10.4s, v24.s[2]
    bic  x27, x8, x7, ror #1
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x28, x9, x8, ror #1
    add      v8.4s, v1.4s, v17.4s
    bic  x29, x5, x9, ror #54
    mla      v20.4s, v27.4s, v31.4s
    bic  x30, x6, x5, ror #45
    mul      v22.4s, v11.4s, v24.s[3]
    eor  x5, x26, x5, ror #8
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x6, x27, x6, ror #28
    sub      v9.4s, v1.4s, v17.4s
    eor  x7, x28, x7, ror #2
    mla      v6.4s, v28.4s, v31.4s
    eor  x8, x29, x8, ror #55
    mul      v1.4s, v8.4s, v24.s[2]
    eor  x9, x30, x9, ror #35
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    bic  x26, x12, x11, ror #42
    add      v10.4s, v3.4s, v19.4s
    bic  x27, x13, x12, ror #36
    mla      v22.4s, v29.4s, v31.4s
    bic  x28, x14, x13, ror #54
    mul      v17.4s, v9.4s, v24.s[3]
    bic  x29, x10, x14, ror #6
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    bic  x30, x11, x10, ror #54
    sub      v11.4s, v3.4s, v19.4s
    eor  x10, x26, x10, ror #32
    mla      v1.4s, v26.4s, v31.4s
    eor  x11, x27, x11, ror #14
    mul      v3.4s, v10.4s, v24.s[2]
    eor  x12, x28, x12, ror #26
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    eor  x13, x29, x13, ror #60
    add      v8.4s, v5.4s, v21.4s
    eor  x14, x30, x14, ror #60
    mla      v17.4s, v27.4s, v31.4s
    bic  x26, x17, x16, ror #61
    mul      v19.4s, v11.4s, v24.s[3]
    bic  x27, x19, x17, ror #54
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    bic  x28, x20, x19
    sub      v9.4s, v5.4s, v21.4s
    bic  x29, x15, x20, ror #24
    mla      v3.4s, v28.4s, v31.4s
    bic  x30, x16, x15, ror #53
    mul      v5.4s, v8.4s, v24.s[2]
    eor  x15, x26, x15, ror #50
    sqrdmulh v26.4s, v8.4s, v25.s[2]
    eor  x16, x27, x16, ror #51
    add      v10.4s, v7.4s, v23.4s
    eor  x17, x28, x17, ror #54
    mla      v19.4s, v29.4s, v31.4s
    eor  x19, x29, x19, ror #24
    mul      v21.4s, v9.4s, v24.s[3]
    eor  x20, x30, x20, ror #13
    sqrdmulh v27.4s, v9.4s, v25.s[3]
    bic  x26, x23, x22, ror #37
    sub      v11.4s, v7.4s, v23.4s
    bic  x27, x24, x23, ror #46
    mla      v5.4s, v26.4s, v31.4s
    bic  x28, x25, x24, ror #48
    mul      v7.4s, v10.4s, v24.s[2]
    bic  x29, x21, x25, ror #45
    sqrdmulh v28.4s, v10.4s, v25.s[2]
    bic  x30, x22, x21, ror #16
    mla      v21.4s, v27.4s, v31.4s
    eor  x21, x26, x21, ror #53
    mul      v23.4s, v11.4s, v24.s[3]
    eor  x22, x27, x22, ror #19
    sqrdmulh v29.4s, v11.4s, v25.s[3]
    eor  x23, x28, x23, ror #30
    mla      v7.4s, v28.4s, v31.4s
    eor  x24, x29, x24, ror #29
    mla      v23.4s, v29.4s, v31.4s
    eor  x25, x30, x25, ror #61
    ldr      x26, [sp, #144]
    str      q0, [x26, #0]
    str      q16, [x26, #512]
    str      q2, [x26, #128]
    str      q18, [x26, #640]
    str      q4, [x26, #256]
    str      q20, [x26, #768]
    str      q6, [x26, #384]
    str      q22, [x26, #896]
    str      q1, [x26, #64]
    str      q17, [x26, #576]
    str      q3, [x26, #192]
    str      q19, [x26, #704]
    str      q5, [x26, #320]
    str      q21, [x26, #832]
    str      q7, [x26, #448]
    str      q23, [x26, #960]
    add      x26, x26, #16
    str      x26, [sp, #144]
    /* Final Keccak rotations + state store + stack wipe */
    ror  x0, x0, #28
    ror  x1, x1, #27
    ror  x2, x2, #45
    ror  x3, x3, #15
    ror  x4, x4, #12
    ror  x5, x5, #12
    ror  x6, x6, #11
    ror  x7, x7, #10
    ror  x8, x8, #20
    ror  x9, x9, #39
    ror  x10, x10, #23
    ror  x11, x11, #51
    ror  x12, x12, #61
    ror  x13, x13, #55
    ror  x14, x14, #1
    ror  x15, x15, #46
    ror  x16, x16, #56
    ror  x17, x17, #56
    ror  x19, x19, #32
    ror  x20, x20, #43
    ror  x21, x21, #20
    ror  x22, x22, #38
    ror  x23, x23, #54
    ror  x24, x24, #9
    ror  x25, x25, #57
    ldr      x30, [sp, #136]
    stp      x0,  x1,  [x30, #0]
    stp      x2,  x3,  [x30, #16]
    stp      x4,  x5,  [x30, #32]
    stp      x6,  x7,  [x30, #48]
    stp      x8,  x9,  [x30, #64]
    stp      x10, x11, [x30, #80]
    stp      x12, x13, [x30, #96]
    stp      x14, x15, [x30, #112]
    stp      x16, x17, [x30, #128]
    stp      x19, x20, [x30, #144]
    stp      x21, x22, [x30, #160]
    stp      x23, x24, [x30, #176]
    str      x25, [x30, #192]
    stp      xzr, xzr, [sp, #128]
    stp      xzr, xzr, [sp, #144]
    ldp      d10, d11, [sp, #112]
    ldp      d8,  d9,  [sp, #96]
    ldp      x29, x30, [sp, #80]
    ldp      x27, x28, [sp, #64]
    ldp      x25, x26, [sp, #48]
    ldp      x23, x24, [sp, #32]
    ldp      x21, x22, [sp, #16]
    ldp      x19, x20, [sp], #160
    hint     #29
    ret
TURKEY_ASM_END turkey_mldsa_invntt_keccak_neon
TURKEY_ASM_NOTES
