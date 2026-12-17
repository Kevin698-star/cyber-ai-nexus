:- module(input,[normalize_case/2,parse_suricata/4]).
:- encoding(utf8).
:- use_module(knowledge).
:- use_module(library(http/json)).
:- use_module(library(date)).
:- use_module(library(lists)).

% Validación en la frontera HTTP; los datos nunca se ejecutan como código Prolog.
require(Goal,Message) :- (call(Goal) -> true ; throw(error(input(Message),_))).
text_value(V,Limit,A) :- require((atom(V);string(V)),'Se esperaba texto.'),
    (atom(V)-> A=V ; atom_string(A,V)), atom_length(A,N),
    require((N>0,N=<Limit),'Texto vacío o demasiado largo.').
field(D,K,V) :- require(get_dict(K,D,V),'Falta un campo obligatorio.').
default(D,K,Default,V) :- (get_dict(K,D,V)->true;V=Default).
list_limit(L,Min,Max) :- require(is_list(L),'Se esperaba una lista.'),length(L,N),require((N>=Min,N=<Max),'Cantidad de elementos inválida.').
normalize_asset(R,A) :- require(is_dict(R),'Activo inválido.'),field(R,id,I),text_value(I,80,Id),
    default(R,criticality,normal,C),text_value(C,20,Crit),require(memberchk(Crit,[normal,critical]),'Criticidad inválida.'),A=_{id:Id,criticality:Crit}.
asset_id(A,I) :- I=A.id.
normalize_time(null,null) :- !.
normalize_time(@(null),null) :- !.
normalize_time(T,T) :- integer(T),T>=0,T=<4102444800, !.
normalize_time(T,V) :- (atom(T);string(T)),catch(parse_time(T,Stamp),_,fail),V is floor(Stamp),V>=0,V=<4102444800, !.
normalize_time(_,_) :- throw(error(input('Fecha inválida: usa Unix en segundos o ISO 8601.'),_)).
normalize_event(Ids,R,N,E) :- require(is_dict(R),'Evento inválido.'),field(R,asset,A),text_value(A,80,Asset),
    field(R,indicator,I),text_value(I,80,Ind),require(memberchk(Asset,Ids),'Activo desconocido.'),require(indicator(Ind,_),'Indicador desconocido.'),
    default(R,status,yes,S),text_value(S,10,Status),require(memberchk(Status,[yes,no]),'Estado inválido: usa yes/no u omite la observación.'),
    default(R,origin,unknown,O),text_value(O,100,Origin),default(R,time,null,T),normalize_time(T,Time),
    default(R,detail,'Observación del usuario',D),text_value(D,500,Detail),format(atom(Id),'E~d',[N]),
    E=_{id:Id,asset:Asset,indicator:Ind,status:Status,origin:Origin,time:Time,detail:Detail}.
normalize_events([],_,_,[]).
normalize_events([R|Rs],Ids,N,[E|Es]) :- normalize_event(Ids,R,N,E),N1 is N+1,normalize_events(Rs,Ids,N1,Es).
normalize_case(R,Case) :- require(is_dict(R),'Caso inválido.'),field(R,name,N),text_value(N,120,Name),
    field(R,assets,As),list_limit(As,1,12),maplist(normalize_asset,As,Assets),maplist(asset_id,Assets,Ids),sort(Ids,Unique),
    require(same_length(Ids,Unique),'Activos duplicados.'),field(R,events,Es),list_limit(Es,0,600),normalize_events(Es,Ids,1,Events),
    Case=_{name:Name,assets:Assets,events:Events}.

% Traducción conservadora de firmas EVE: una alerta es una observación, no una confirmación.
signature(scan_alert,['port scan',portscan,'nmap scan']).
signature(auth_alert,['brute force',bruteforce,'brute-force']).
signature(sql_alert,['sql injection',sqli]).
signature(xss_alert,['cross site scripting','cross-site scripting',' xss']).
signature(arp_alert,['arp spoof','arp poison']).
signature(ransom_alert,[ransomware]).
signature(phishing_alert,[phishing]).
signature(dlp_alert,['data loss prevention','data exfiltration']).
signature(dns_alert,['dns spoof','dns poison']).
signature(malware_alert,[malware]).
alert_event(R,E) :- is_dict(R),get_dict(event_type,R,alert),get_dict(alert,R,A),is_dict(A),get_dict(signature,A,S),atom(S),
    downcase_atom(S,L0),atom_concat(' ',L0,L),signature(I,Terms),member(T,Terms),sub_atom(L,_,_,_,T),
    get_dict(dest_ip,R,D),get_dict(src_ip,R,O),atom(D),atom(O),D\=='',O\=='',!,
    default(R,timestamp,null,Time),atom_concat('Alerta IDS: ',S,Detail0),atom_length(Detail0,Len),
    (Len>500->sub_atom(Detail0,0,500,_,Detail);Detail=Detail0),
    E=_{asset:D,origin:O,indicator:I,status:yes,time:Time,detail:Detail}.
parse_line(Line,R) :- atom_string(A,Line),catch(atom_json_dict(A,R,[value_string_as(atom)]),_,throw(error(input('Línea JSONL inválida.'),_))).
nonempty(L) :- normalize_space(string(S),L),S\="".
parse_suricata(Text,Crit,Case,Stats) :- text_value(Text,1000000,A),atom_string(A,S),split_string(S,"\n","\r",Ls0),include(nonempty,Ls0,Ls),
    list_limit(Ls,1,10000),maplist(parse_line,Ls,Records),findall(E,(member(R,Records),alert_event(R,E)),Events),
    require(Events\=[],'No se encontraron alertas compatibles.'),findall(D,(member(E,Events),D=E.asset),Ds),sort(Ds,Ids),
    findall(_{id:D,criticality:Crit},member(D,Ids),Assets),normalize_case(_{name:'Importación Suricata',assets:Assets,events:Events},Case),
    length(Events,N),length(Records,Total),Ignored is Total-N,Stats=_{imported:N,ignored:Ignored}.
