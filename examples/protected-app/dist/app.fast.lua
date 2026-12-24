if os and os.getenv and os.getenv("\76\080\95\66\85\073\076\68\95\77\065\82\075")=="1" then
io.stderr:write("\076\80\055\032\101\100\102\52\97\100\056\101\049\99\100\48\032\51\099\102\97\098\57\032\48\100\055\049\54\097\50\102\032\45\32\045\10")os.exit(0)end

local tfTIS,fvGZRy=string.char,table.concat;
local MSqtJNg=bit; 
local NrZHTf,ZuVgwnpQ,whCx,rsEHI=MSqtJNg.band,MSqtJNg.bxor,MSqtJNg.rol,MSqtJNg.rshift; 
local yYXm={(459*6621948+108),(818*3379613+516),(338*12461258+50),(781*2976212+532),(89*37064704+5),(191*2860422+168),(901*3467376+415),(589*2349488+261)};

local function jNwY(oK,PZy,RvvN,pkO,wkJ)oK[PZy]=MSqtJNg.tobit(oK[PZy]+oK[RvvN]); 
oK[wkJ]=whCx(ZuVgwnpQ(oK[wkJ],oK[PZy]),16);  oK[pkO]=MSqtJNg.tobit(oK[pkO]+oK[wkJ]);  oK[RvvN]=whCx(ZuVgwnpQ(oK[RvvN],oK[pkO]),12); 
  oK[PZy]=MSqtJNg.tobit(oK[PZy]+oK[RvvN]); oK[wkJ]=whCx(ZuVgwnpQ(oK[wkJ],oK[PZy]),8); 
oK[pkO]=MSqtJNg.tobit(oK[pkO]+oK[wkJ]); 
oK[RvvN]=whCx(ZuVgwnpQ(oK[RvvN],oK[pkO]),14/2) end;
 local function rqBHJFef(ZAxD,rr,qK,Hh) local fgDd={(581*1545155+375),(420*1224715+147),(341*1327220+233),(7*35249337+3),yYXm[1],yYXm[2],yYXm[3],yYXm[4],yYXm[5],yYXm[6],yYXm[7],yYXm[8],Hh,ZAxD,rr,qK}; 
local vms={3,2,16,7,6,15,9,10,4,8,5,1,14,12,13,11}; 
  local oK={};
  for NDRi=1,16 do oK[vms[NDRi]]=MSqtJNg.tobit(fgDd[NDRi]) end;

for WK=0,(366*0+7) do jNwY(oK,7,10,1,11);jNwY(oK,2,15,8,12);jNwY(oK,3,6,4,14);jNwY(oK,16,9,5,13);jNwY(oK,2,9,1,14);jNwY(oK,7,6,8,13);jNwY(oK,16,10,4,12);jNwY(oK,3,15,5,11) end;
local Jm={};  for NDRi=1,16 do local OOn=MSqtJNg.tobit(oK[vms[NDRi]]+MSqtJNg.tobit(fgDd[NDRi])); 
Jm[#Jm+1]=NrZHTf(OOn,255);

  Jm[#Jm+1]=NrZHTf(rsEHI(OOn,8),255);  Jm[#Jm+1]=NrZHTf(rsEHI(OOn,16),255);   Jm[#Jm+1]=NrZHTf(rsEHI(OOn,24),255);  end;
  return Jm end; 
local function foqQaED(HR)local fKNr,dtW,eF,yA=HR[4],HR[1],HR[2],HR[3]; local Jm,ZlSc,DJQ={},1,0;   while ZlSc<=#fKNr do
  local IVjU=rqBHJFef(dtW,eF,yA,DJQ); 
  for NDRi=1,64 do if ZlSc>#fKNr then break end;
Jm[ZlSc]=tfTIS(ZuVgwnpQ(fKNr:byte(ZlSc),IVjU[NDRi]));  ZlSc=ZlSc+1 end;   DJQ=DJQ+1;

end;

  return fvGZRy(Jm) end; local agExOx={{3903833284,1143934389,1201211585,"xR\153\212\244\236s\024\247Q"},{3383266975,503850156,740236742,"\032\001\121\079\018"},{2862766203,4158733219,279261899,"\093\038\131\059\051\064\055\234\216"},{2342199894,3518648985,4113319888,"\039\052\173\008"},{1821699122,2878564752,3652345045,"\154r\001\191\136\243B\007\206\139"},{1301198349,2238480518,3191370202,"\089\032\127\187\037\140\217\195\219\177"},{780632040,1598396285,2730395359,"\068\081\034\135\089\223\244\090\027\059\059\039\035\179\226\201"},{260065732,958377587,2269420516,"\242\204\168"},{4034532255,318293354,1808445673,""},{3514031482,3973176416,1347470830,"\221H2\012Q\021\1974\211\229\232\238|"},{2993465174,3333092183,886495987,"\235\157"},{2472964401,2692942414,425521144,"\174(\213\140Q\181\022\237\183d"},{1952398092,2052858180,4259448061,"\1821O\160(\152\208\179\012\134"},{1431831784,1412773947,3798473218,"\178\072\130\217"},{911396547,772689713,3337498375,"\243\204<\019\225\027\027\1680\017"},{390830239,132605480,2876523532,"\252\136@\025\167a\159\177\198\092"},{4165296762,3787488542,2415548689,"\197H\014)\133q\149\250[\180\003\180\128(\242\219H^\206\034"},{3644730453,3147404309,1954573846,"\144\013\129["},{3124229681,2507320075,1493599003,"\018\034\027B%\137\1610\214\152\154\029\145\148a\221\168\005O\2193y\010\021\161l_"},{2603728908,1867235842,1032624160,"M}?\232\248\157\248\135\213^\172"},{2083162599,1227151609,571649317,"\226\160\0113\027\194\027v\163Mf\164 g\193B\174\164\020"},{1562596291,587067375,110674474,"\000\158\036\144\240\221\145\240\042\060\048\057"},{1042095518,4241884902,3944666927,"B/\128\175\249\174\034A\165\031<Q'\002\010a\196i\212G\0289\147\177\134o"},{521594745,3601800668,3483692084,":*\203OC\139\031\034"},{1028437,2961716435,3022651705,"\129\057\111\134\243\229\110\211\156\237"},{3775494960,2321697737,2561676862,"xW\212p\171\129\160\182fT\013v\191\145\175\023\241Rr"}};local dDYccXo={};for i=1,#agExOx do dDYccXo[i]=foqQaED(agExOx[i]) end;local VhzGgx={[(dDYccXo[1])]=(dDYccXo[2]),[(dDYccXo[3])]=(dDYccXo[4]),}local equgud={alpha={(dDYccXo[5]),(dDYccXo[6]),(dDYccXo[7])},beta={(dDYccXo[5])},}local function gBSlEc(CIPnaf)local bgFEDf=0 for qHtIpd=1,#CIPnaf do bgFEDf=(bgFEDf*31+CIPnaf:byte(qHtIpd))%100003 end return bgFEDf end local function OwMmxc(oQmvkX)return(oQmvkX:gsub((dDYccXo[8]),(dDYccXo[9]))):upper()end local function fSOfGb(QVkOff)local pBnGCc=OwMmxc(QVkOff)local dRuRne=VhzGgx[pBnGCc]if not dRuRne then return nil,(dDYccXo[10])..pBnGCc end local ugmnzc=equgud[dRuRne]return{tier=dRuRne,id=gBSlEc(pBnGCc),features=table.concat(ugmnzc,(dDYccXo[11])),count=#ugmnzc,}end local function Gqtqqf(kvPJff)print((dDYccXo[12])..kvPJff.tier)print((dDYccXo[13])..string.format((dDYccXo[14]),kvPJff.id))print((dDYccXo[15])..kvPJff.features)return kvPJff.count end local function pBZzkc()local SUCspb,roXHhe=fSOfGb((dDYccXo[16]))assert(SUCspb,roXHhe)assert(SUCspb.tier==(dDYccXo[2])and SUCspb.count==3,(dDYccXo[17]))assert(not fSOfGb((dDYccXo[18])),(dDYccXo[19]))local txxLcb=assert(fSOfGb((dDYccXo[20])))assert(txxLcb.count==1,(dDYccXo[21]))print((dDYccXo[22]))return true end local function gQhBXe(NnHHPc)print((dDYccXo[23]))print((dDYccXo[24]).._VERSION)local wriVVd=tostring(NnHHPc[1]or(dDYccXo[1]))if wriVVd==(dDYccXo[25])then return pBZzkc()and 0 or 1 end local BbdZOe,gVrujd=fSOfGb(wriVVd)if not BbdZOe then print((dDYccXo[26])..gVrujd)return 2 end Gqtqqf(BbdZOe)return 0 end return gQhBXe(arg or{})