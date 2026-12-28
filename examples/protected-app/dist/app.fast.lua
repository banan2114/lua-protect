if os and os.getenv and os.getenv("\76\080\95\66\85\073\076\68\95\77\065\82\075")=="1" then
if os.exit and io and io.stderr and io.stderr.write then io.stderr:write("\076\80\055\032\101\100\102\52\97\100\056\101\049\99\100\48\032\51\099\102\97\098\57\032\48\100\055\049\54\097\50\102\032\45\32\045\10") os.exit(0) end end

local tfTIS,fvGZRy=string.char,table.concat;
local MSqtJNg=(bit32 and 
  {band=bit32.band  ,  rol=bit32.lrotate  ,  rshift=bit32.rshift  ,  bxor=bit32.bxor  ,  tobit=function(v)return bit32.band(v,0xFFFFFFFF)end  ,  lshift=bit32.lshift}
 or
  (bit and  {lshift=bit.lshift
  , tobit=function(v)return bit.band(v,0xFFFFFFFF)end
  , rol=bit.rol
  , bxor=bit.bxor
  , band=bit.band
  , rshift=bit.rshift}
  or
 (function() local rK={} rK.rshift=function(x,n) return math.floor(x/2^n) end
   rK.rol=function(x,n) return math.floor(x/2^(32 - n))+((x*2^n)%4294967296) end   rK.band=function(fHHy,Chzv) local wS,xpm=0,1 for zRj=1,32 do local TToY,mE=fHHy%2,Chzv%2 if TToY==1 and mE==1 then wS=wS+xpm end fHHy=(fHHy-TToY)/2 Chzv=(Chzv-mE)/2 xpm=xpm* 2 end return wS end
  rK.lshift=function(x,n) return (x*2^n)%0x100000000 end
   rK.tobit=function(x) return x%0x100000000 end
   rK.bxor=function(fHHy,Chzv) local wS,xpm=0,1 local zRj=32 while zRj>0 do zRj=zRj-1 local TToY,mE=fHHy%2,Chzv%2 if mE~=TToY then wS=wS+xpm end fHHy=(fHHy-TToY)/2 Chzv=(Chzv-mE)/2 xpm=xpm* 2 end return wS end  return {rol=rK.rol  , lshift=rK.lshift  , tobit=rK.tobit  , bxor=rK.bxor  , rshift=rK.rshift  , band=rK.band } end)())); 
local NrZHTf,ZuVgwnpQ,whCx,rsEHI=MSqtJNg.band,MSqtJNg.bxor,MSqtJNg.rol,MSqtJNg.rshift; 
local yYXm={(770*3947369+110),(676*4089532+318),(896*4700787+102),(378*6149264+312),(187*17640420+121),(228*2396231+102),(366*8535809+97),(538*2572209+251)};
local function jNwY(oK,PZy,RvvN,pkO,wkJ)  oK[PZy]=MSqtJNg.tobit(oK[PZy]+oK[RvvN]);
  oK[wkJ]=whCx(ZuVgwnpQ(oK[wkJ],oK[PZy]),2^4);
oK[pkO]=MSqtJNg.tobit(oK[pkO]+oK[wkJ]);  oK[RvvN]=whCx(ZuVgwnpQ(oK[RvvN],oK[pkO]),3*4); 
oK[PZy]=MSqtJNg.tobit(oK[PZy]+oK[RvvN]);

  oK[wkJ]=whCx(ZuVgwnpQ(oK[wkJ],oK[PZy]),2^3);  oK[pkO]=MSqtJNg.tobit(oK[pkO]+oK[wkJ]);oK[RvvN]=whCx(ZuVgwnpQ(oK[RvvN],oK[pkO]),0x07)  end;
  local function rqBHJFef(ZAxD,rr,qK,Hh) local fgDd={(241*3725043+67),(610*843246+387),(560*808182+333),(879*280711+393),yYXm[1],yYXm[2],yYXm[3],yYXm[4],yYXm[5],yYXm[6],yYXm[7],yYXm[8],Hh,ZAxD,rr,qK};   local vms={15,1,9,6,12,2,4,5,11,3,14,8,16,7,10,13}; local oK={}; 
  for NDRi=1,16 do oK[vms[NDRi]]=MSqtJNg.tobit(fgDd[NDRi]) end;  for WK=1,(174*0+8) do jNwY(oK,1,2,3,7); jNwY(oK,15,12,11,16); jNwY(oK,9,4,14,10); jNwY(oK,6,5,8,13); jNwY(oK,1,4,8,16); jNwY(oK,9,5,11,7); jNwY(oK,6,12,3,10); jNwY(oK,15,2,14,13) end;
local Jm={}; for NDRi=1,16 do local OOn=MSqtJNg.tobit(oK[vms[NDRi]]+MSqtJNg.tobit(fgDd[NDRi]));
Jm[#Jm+1]=NrZHTf(OOn,255);

  Jm[#Jm+1]=NrZHTf(rsEHI(OOn,8),255);Jm[#Jm+1]=NrZHTf(rsEHI(OOn,16),255);  Jm[#Jm+1]=NrZHTf(rsEHI(OOn,24),255);  end;
  return Jm
end;  local function foqQaED(HR)local fKNr,dtW,eF,yA=HR[4],HR[1],HR[2],HR[3];  local Jm,ZlSc,DJQ={},1,0;

  repeat
local IVjU=rqBHJFef(dtW,eF,yA,DJQ);

local aXok=#fKNr-ZlSc+1;  if aXok>64 then aXok=64 end; for NDRi=1,aXok do Jm[ZlSc]=tfTIS(ZuVgwnpQ(fKNr:byte(ZlSc),IVjU[NDRi]));ZlSc=ZlSc+1 end;   DJQ=DJQ+1;   until ZlSc>#fKNr; 
return fvGZRy(Jm) end;  local agExOx={{2657860358,1411726098,3102007097,"\005\139\241\247\178\213kL\210\157"},{2137359585,771641865,2641032254,"\089\118\150\133\205"},{1616793277,131557631,2179991875,"\171\007\244\162\129\170\166\254\046"},{1096226968,3786440694,1719017032,"\244\172\097\242"},{575791732,3146356460,1258042189,"\171i\202\027>EHA\253\200"},{55225423,2506272227,797067346,"\094\090\117\241\206\210\224\137\094\166"},{3829691946,1866187994,336092503,"\035\072\067\204\252\118\133\015\089\242\115\250\222\071\010\050"},{3309125638,1226103760,4170084956,"\102\200\035"},{2788559329,586019527,3709110113,""},{2268124092,4240837053,3248135270,"\2129\255\239\2179\152i\004\147,\008\174"},{1747557784,3600752820,2787160427,"\173\176"},{1226991475,2960668586,2326185584,"u\215]\1501\1698\000a)"},{706490702,2320584353,1865210741,"\142\025fC#\214~\007\001;"},{185989930,1680500119,1404235898,"\205\205\065\069"},{3960390917,1040415886,943195519,"\143\005\156\004\219}\234\231\127\022"},{3439890145,400331653,482220676,"\238h\161\163\025\238\224\220q\158"},{2919323836,4055214715,21245833,"\130\223\181\196\135Yp\158\247\025\2184\228\181n\231\219g\206,"},{2398757527,3415196018,3855238286,"\177\166l\199"},{1878322291,2775111784,3394263443,"J\216y\213\0070\159\193:B\019\164\188\139}\169\163.\170\221\222\011\208*\228\194O"},{1357755982,2135027551,2933288600,"\142\245w\236\226\242A\005\019\151\140"},{837189673,1494877781,2472313757,"\158\146'f\158\024\199\1613\251\169\166\154|\216\163\252\018\221"},{316688901,854793548,2011338914,"\206\048\078\228\213\014\004\153\061\199\098\192"},{4091089888,214709314,1550364071,"\148\225\159\185\173\1841\136/ \248G\0181F\216\147\252Wv\034\018\0010j\169"},{3570654651,3869592377,1089389228,"\224Il:\197\026g\229"},{3050088343,3229508144,628414385,"\183\079\009\109\010\081\181\165\182\239"},{2529522034,2589423910,167505078,"f\134+\015\029\238K\1521W\170u\172\210\233;\238\194\246"}};local dDYccXo={};for i=1,#agExOx do dDYccXo[i]=foqQaED(agExOx[i]) end;local VhzGgx={[(dDYccXo[1])]=(dDYccXo[2]),[(dDYccXo[3])]=(dDYccXo[4]),}local equgud={alpha={(dDYccXo[5]),(dDYccXo[6]),(dDYccXo[7])},beta={(dDYccXo[5])},}local function gBSlEc(CIPnaf)local bgFEDf=0 for qHtIpd=1,#CIPnaf do bgFEDf=(bgFEDf*31+CIPnaf:byte(qHtIpd))%100003 end return bgFEDf end local function OwMmxc(oQmvkX)return(oQmvkX:gsub((dDYccXo[8]),(dDYccXo[9]))):upper()end local function fSOfGb(QVkOff)local pBnGCc=OwMmxc(QVkOff)local dRuRne=VhzGgx[pBnGCc]if not dRuRne then return nil,(dDYccXo[10])..pBnGCc end local ugmnzc=equgud[dRuRne]return{tier=dRuRne,id=gBSlEc(pBnGCc),features=table.concat(ugmnzc,(dDYccXo[11])),count=#ugmnzc,}end local function Gqtqqf(kvPJff)print((dDYccXo[12])..kvPJff.tier)print((dDYccXo[13])..string.format((dDYccXo[14]),kvPJff.id))print((dDYccXo[15])..kvPJff.features)return kvPJff.count end local function pBZzkc()local SUCspb,roXHhe=fSOfGb((dDYccXo[16]))assert(SUCspb,roXHhe)assert(SUCspb.tier==(dDYccXo[2])and SUCspb.count==3,(dDYccXo[17]))assert(not fSOfGb((dDYccXo[18])),(dDYccXo[19]))local txxLcb=assert(fSOfGb((dDYccXo[20])))assert(txxLcb.count==1,(dDYccXo[21]))print((dDYccXo[22]))return true end local function gQhBXe(NnHHPc)print((dDYccXo[23]))print((dDYccXo[24]).._VERSION)local wriVVd=tostring(NnHHPc[1]or(dDYccXo[1]))if wriVVd==(dDYccXo[25])then return pBZzkc()and 0 or 1 end local BbdZOe,gVrujd=fSOfGb(wriVVd)if not BbdZOe then print((dDYccXo[26])..gVrujd)return 2 end Gqtqqf(BbdZOe)return 0 end return gQhBXe(arg or{})