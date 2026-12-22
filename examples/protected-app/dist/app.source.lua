if os and os.getenv and os.getenv("\76\080\095\066\85\073\76\68\95\077\065\082\75")=="1" then
io.stderr:write("\76\80\055\32\101\51\102\97\100\52\100\100\49\100\50\051\32\49\98\57\097\100\48\32\048\100\055\049\054\97\050\102\032\045\32\45\10")os.exit(0)end

local MiFzjoqL,EYcrShb=string.char,table.concat;  local FDZlBm=bit; 
  local TdPoYr,ZPGWH,UaaO,qPctBS=FDZlBm.band,FDZlBm.bxor,FDZlBm.rol,FDZlBm.rshift; 
  local LaMtUzDI=FDZlBm.lshift;  local WATg={(760*4192510+545),(240*11561657+39),(447*8545649+24),(802*4061937+238),(609*698099+413),(100*24903677+58),(844*1139555+453),(751*5495170+565)};

  local function KKUFabmU(MA,Yn,VBd,PO)
local dX,tWdu,dW,wH=ZPGWH(WATg[1],Yn),ZPGWH(WATg[2],VBd),ZPGWH(WATg[3],MA),ZPGWH(ZPGWH(WATg[4],MA),ZPGWH(Yn,VBd)); 
local JLrp={dX,tWdu,dW,wH}; 
local mE={}; 
for Emu=1,8 do
local Xat=FDZlBm.tobit(PO*8+Emu); 
local Kmh=FDZlBm.tobit(MA+Emu); 
local BqF=0; 
for cgRF=1,32 do
local Xjf=FDZlBm.tobit(ZPGWH(LaMtUzDI(Kmh,4),qPctBS(Kmh,5))+Kmh); 
Xat=FDZlBm.tobit(Xat+ZPGWH(Xjf,FDZlBm.tobit(BqF+JLrp[TdPoYr(BqF,3)+1]))); 
BqF=FDZlBm.tobit(BqF+(187*14194843+120)); 
Xjf=FDZlBm.tobit(ZPGWH(LaMtUzDI(Xat,4),qPctBS(Xat,5))+Xat); 
Kmh=FDZlBm.tobit(Kmh+ZPGWH(Xjf,FDZlBm.tobit(BqF+JLrp[TdPoYr(qPctBS(BqF,11),3)+1]))); 
end; 
for FNH=0,3 do mE[#mE+1]=TdPoYr(qPctBS(Xat,FNH*8),255) end; 
for FNH=0,3 do mE[#mE+1]=TdPoYr(qPctBS(Kmh,FNH*8),255) end; 
end; 
return mE
end; 
local function ZXBKuw(ktb) local MA=ktb[1]; local sI=ktb[4]; local VBd=ktb[3]; local Yn=ktb[2];

local mE,rb,swHD={},1,0;  while rb<=#sI do
  local AyhL=KKUFabmU(MA,Yn,VBd,swHD); 
for EQ=1,64 do if rb>#sI then break end;  mE[rb]=MiFzjoqL(ZPGWH(sI:byte(rb),AyhL[EQ]));
 rb=rb+1 end;   swHD=swHD+1;   end; return EYcrShb(mE) end;
local qdvc={{509398122,2718106159,846154794,"\2246v\218".."\030\2020".."\188\140".."x"},{4283799110,2078021926,385179951,"\132\073\164\011\215"},{3763298337,1437937692,4219172404,"\177\166\187\205\133\221\059\056\209"},{3242732028,797853459,3758197561,"y\205(|"},{2722231256,157769225,3297222718,"\219\128)".."}\166\014".."\156,s\228"},{2201730483,3812652288,2836247875,"\170\081\157\163\196\009\018\019\127\167"},{1681164175,3172568054,2375338568,"\207\072\221\068\001\159\143\186\214\011\120\048\151\125\019\189"},{1160597866,2532483821,1914363725,"\230\064\117"},{640097093,1892399588,1453388882,""},{119596321,1252315354,992348503,"\000\157\108\057\168\167\052\251\225\063\054\063\133"},{3893997308,612231121,531373660,"\125\173"},{3373496535,4267179719,70398817,"\075\145\212\062\246\149\014\017\028\063"},{2852930227,3627029950,3904391270,"\161\176\196\231\248\255\199\087\240\153"},{2332363918,2986945716,3443416427,"\134\074\059\073"},{1811928681,2346861483,2982441584,"\121\070\075\243\059\114\049\175\111\163"},{1291362373,1706777249,2521466741,"\124\007".."\102\146".."\178\026".."\118\228\186".."\010"},{770861600,1066693016,2060491898,"\120\169\089\124\249\163\000\051\121\235\088\240\057\226\059\069\166\165\226\064"},{250295291,426608783,1599517056,"\254\152\045\097"},{4024761815,4081491845,1138542213,"\231\207\150\199\129\029\037\143\076\067\044\167\128\164\030\225\005\169\140\141\004\143\125\161\000\252\117"},{3504261042,3441407612,677567370,"\218\205\105\226\254\205\037\009\206\173\080"},{2983694734,2801323378,216592527,"\241\031\102\169\221\207\034\118\150\174\166\189\119\096\230\004\142\055\062"},{2463128425,2161239145,4050519444,"\140\249\234\154\211\133\192\208\172\021\090\132"},{1942627652,1521154911,3589544601,"\044\195\216\237\024\234\029\133\069\117\082\033\191\135\068\221\060\223\144\048\093\185\193\071\115\211"},{1422126880,881005142,3128569758,"\096\215\139\166\179\103\086\139"},{901560571,240920909,2667594915,"\101\012\204\029\215\180\032\092\007\027"},{381059798,3895803971,2206620072,"\206\001\017\107\067\116\232\061\065\065\028\001\032\097\216\166\207\050\213"}};local OYlLVorb={};local function lhbBZIS(i)local v=OYlLVorb[i];if v==nil then v=ZXBKuw(qdvc[i]);OYlLVorb[i]=v end;return v end;local exlu=(311*210+211);
do local RHey=(888*235+428)%exlu;local KorQvKVR=...;local VLNq=3;repeat RHey=(RHey*10+11)%exlu;VLNq=VLNq-1 until VLNq==0;if KorQvKVR and RHey%10~=0 then local function IqlrHPA(VLNq)return (VLNq*21+55)%exlu end;RHey=IqlrHPA(RHey) end end;
do local NwhuwH=(657-960)*620%exlu;local XmQfpTix=...;for VsHyBrw=1,7 do NwhuwH=(NwhuwH+VsHyBrw*8+56)%exlu;if XmQfpTix and VsHyBrw==3 then NwhuwH=(NwhuwH-69)%exlu end end;if not XmQfpTix and NwhuwH%33==11 then NwhuwH=(NwhuwH*18+51)%exlu end end;
do local PRVQyUjg=(267+773)*951%exlu;local kIFssdI=...;for khTaQaE=1,5 do if kIFssdI then PRVQyUjg=(PRVQyUjg*9+77)%exlu else PRVQyUjg=(PRVQyUjg+49)%exlu end end;if kIFssdI and PRVQyUjg%50==2 then PRVQyUjg=(PRVQyUjg*13+44)%exlu end end;
do local fBlwOBP=(790-319)*189%exlu;local OCaN=...;for YAHjTwn=1,5 do fBlwOBP=(fBlwOBP+YAHjTwn*7+24)%exlu;if OCaN and YAHjTwn==1 then fBlwOBP=(fBlwOBP-29)%exlu end end;if not OCaN and fBlwOBP%48==11 then fBlwOBP=(fBlwOBP*16+29)%exlu end end;
do local iEaI=(822*380+919)%exlu;local qSLj=...;local oQHR=6;repeat iEaI=(iEaI*3+26)%exlu;oQHR=oQHR-1 until oQHR==0;if qSLj and iEaI%15~=14 then local function rbYGhtG(oQHR)return (oQHR*20+14)%exlu end;iEaI=rbYGhtG(iEaI) end end;
do local uiuYo=(629+561)*817%exlu;local agLfAFUP=...;for HscFbSwA=1,6 do if agLfAFUP then uiuYo=(uiuYo*6+28)%exlu else uiuYo=(uiuYo+32)%exlu end end;if agLfAFUP and uiuYo%83==12 then uiuYo=(uiuYo*4+9)%exlu end end;
do local MuSoeg=(325-552)*567%exlu;local dsbfmH=...;for ieRWQu=2,8 do MuSoeg=(MuSoeg+ieRWQu*6+63)%exlu;if dsbfmH and ieRWQu==2 then MuSoeg=(MuSoeg-135)%exlu end end;if not dsbfmH and MuSoeg%14==8 then MuSoeg=(MuSoeg*4+64)%exlu end end;
do local jMoS=(931-424)*841%exlu;local XTpNn=...;for bboKPQ=2,5 do jMoS=(jMoS+bboKPQ*3+25)%exlu;if XTpNn and bboKPQ==1 then jMoS=(jMoS-84)%exlu end end;if not XTpNn and jMoS%70==11 then jMoS=(jMoS*10+85)%exlu end end;
local OKAHgI={[(lhbBZIS(1))]=(lhbBZIS(2)),[(lhbBZIS(3))]=(lhbBZIS(4)),}local qwPDoc={alpha={(lhbBZIS(5)),(lhbBZIS(6)),(lhbBZIS(7))},beta={(lhbBZIS(5))},}local function KXGZbc(vHCFwc)local JWLBte=((((0+28)*6+32)-32)/6-28) for TSqDQe=((((1+21)*4+87)-87)/4-21),#vHCFwc do JWLBte=(JWLBte*(((31+10)*7-70)/7)+vHCFwc:byte(TSqDQe))%((((100003+17)*8+51)-51)/8-17) end return JWLBte end local function JaYRab(cannEe)return(cannEe:gsub((lhbBZIS(8)),(lhbBZIS(9)))):upper()end local function vVAgjf(ZIRSAe)local rAhpNb=JaYRab(ZIRSAe)local srkxld=OKAHgI[rAhpNb]if not srkxld then return nil,(lhbBZIS(10))..rAhpNb end local ZZEpgc=qwPDoc[srkxld]return{tier=srkxld,id=KXGZbc(rAhpNb),features=table.concat(ZZEpgc,(lhbBZIS(11))),count=#ZZEpgc,}end local function mcuElg(wHZfIc)print((lhbBZIS(12))..wHZfIc.tier)print((lhbBZIS(13))..string.format((lhbBZIS(14)),wHZfIc.id))print((lhbBZIS(15))..wHZfIc.features)return wHZfIc.count end local function NtrSDb()local zSpGHd,MPLCee=vVAgjf((lhbBZIS(16)))assert(zSpGHd,MPLCee)assert(zSpGHd.tier==(lhbBZIS(2))and zSpGHd.count==((((3+24)*8+24)-24)/8-24),(lhbBZIS(17)))assert(not vVAgjf((lhbBZIS(18))),(lhbBZIS(19)))local imrrWB=assert(vVAgjf((lhbBZIS(20))))assert(imrrWB.count==(((1*7+87)-87)/7),(lhbBZIS(21)))print((lhbBZIS(22)))return true end local function iHlSdb(FtDJVb)print((lhbBZIS(23)))print((lhbBZIS(24)).._VERSION)local SDEUGf=tostring(FtDJVb[(((1+40)*4-160)/4)]or(lhbBZIS(1)))if SDEUGf==(lhbBZIS(25))then return NtrSDb()and(((0+2)*3-6)/3) or(((1-26)*5+130)/5) end local ZORQje,uPTtbf=vVAgjf(SDEUGf)if not ZORQje then print((lhbBZIS(26))..uPTtbf)return(((2+47)*5-235)/5) end mcuElg(ZORQje)return(((0+29)*8-232)/8) end return iHlSdb(arg or{})