:- module(engine,[analyze/2,catalog/1,indicator_state/4]).
:- encoding(utf8).
:- use_module(knowledge).
:- use_module(library(lists)).

catalog(_{indicators:Indicators,threats:Threats,rules:Rules,transitions:Transitions,vulnerabilities:Vulnerabilities,controls:Controls,countermeasures:Measures,counts:Counts}) :-
    findall(_{id:I,question:Q},indicator(I,Q),Indicators),
    findall(_{id:A,name:N,base_risk:R,stage:S,description:D,category:C},(threat(A,N,R,S,D),category(A,C)),Threats),
    findall(_{id:Id,threat:A,required:Req,note:Note},(rule(Id,A,Req),rule_note(Id,Note)),Rules),
    findall(_{from:A,to:B},transition(A,B),Transitions),
    findall(_{threat:A,id:V,name:N},vulnerability(A,V,N),Vulnerabilities),
    findall(_{threat:A,id:C,name:N},control(A,C,N),Controls),
    findall(_{threat:A,priority:P,action:M},countermeasure(A,P,M),Measures),
    length(Indicators,NI),length(Threats,NT),length(Rules,NR),length(Transitions,NX),
    Counts=_{indicators:NI,threats:NT,rules:NR,transitions:NX,vulnerabilities:NT,controls:NT}.

% Negación por fallo solo comprueba ausencia de observaciones; no implica falsedad.
observed(Events,I,S) :- member(E,Events), E.indicator == I, E.status == S.
indicator_state(Events,I,conflict,Matches) :-
    observed(Events,I,yes), observed(Events,I,no), !,
    include(has_indicator(I),Events,Matches).
indicator_state(Events,I,yes,Matches) :- observed(Events,I,yes), !,
    include(has_indicator(I),Events,Matches).
indicator_state(Events,I,no,Matches) :- observed(Events,I,no), !,
    include(has_indicator(I),Events,Matches).
indicator_state(_,_,unknown,[]).
has_indicator(I,E) :- E.indicator == I.

% Recursividad: construir una prueba explicable por cada condición.
proof([],_,[]).
proof([I|Is],Events,[P|Ps]) :-
    indicator_state(Events,I,S,E), indicator(I,Q),
    P=_{indicator:I,question:Q,state:S,evidence:E}, proof(Is,Events,Ps).
state_is(S,P) :- P.state == S.
state_count(S,Proof,N) :- include(state_is(S),Proof,L),length(L,N).
rule_status(_,_,C,_,conflict) :- C>0, !.
rule_status(_,N,_,_,contradicted) :- N>0, !.
rule_status(Y,0,0,0,supported) :- Y>0, !.
rule_status(Y,0,0,_,suspicious) :- Y>0, !.
rule_status(_,_,_,_,unknown).
rank(supported,5). rank(conflict,4). rank(suspicious,3). rank(unknown,2). rank(contradicted,1).
rule_result(Events,A,R) :-
    rule(Id,A,Req),proof(Req,Events,P),
    state_count(yes,P,Y),state_count(no,P,N),state_count(conflict,P,C),state_count(unknown,P,U),
    rule_status(Y,N,C,U,S),length(Req,T), Coverage is round(100*Y/T),
    rule_note(Id,Note), R=_{rule:Id,note:Note,status:S,proof:P,matched:Y,total:T,coverage:Coverage}.
% Todas las alternativas se conservan; elige la mejor por estado, cobertura y especificidad.
rule_key(R,Key-R) :- rank(R.status,K), A is -K, B is -R.coverage, C is -R.total, Key=key(A,B,C).
best_rule(Rules,Best) :- maplist(rule_key,Rules,Pairs),keysort(Pairs,[_-Best|_]).
risk_label(1,low). risk_label(2,medium). risk_label(3,high). risk_label(4,critical).
critical_bonus(critical,1) :- !.
critical_bonus(_,0).
risk_for(Status,Base,Crit,Level,Label) :-
    memberchk(Status,[supported,suspicious,conflict]), !,
    critical_bonus(Crit,B),Level is min(4,Base+B),risk_label(Level,Label).
risk_for(_,_,_,0,undetermined).
asset_event(Id,E) :- E.asset == Id.
attack_result(Asset,Events,H) :-
    threat(A,N,Base,Stage,Desc),findall(R,rule_result(Events,A,R),Rules),best_rule(Rules,Best),
    risk_for(Best.status,Base,Asset.criticality,Level,Label),
    findall(_{priority:P,action:M},countermeasure(A,P,M),Measures),
    ( memberchk(Best.status,[supported,suspicious,conflict]) -> Actions=Measures ; Actions=[] ),
    category(A,Category), vulnerability(A,_,V), control(A,_,Control),
    H=_{asset:Asset.id,threat:A,name:N,description:Desc,stage:Stage,category:Category,vulnerability:V,control:Control,status:Best.status,
         risk:Label,risk_level:Level,best:Best,alternatives:Rules,actions:Actions}.
asset_results(Events,Asset,Results) :- include(asset_event(Asset.id),Events,Own),
    findall(H,attack_result(Asset,Own,H),Results).

% Correlación: evidencia afirmativa, mismo activo y ORIGEN conocido en todas las
% condiciones de ambas reglas, en orden temporal y dentro de 3600 segundos.
% Una prueba por origen usa la primera observación de cada indicador en ese origen.
proof_time(Origin,P,T) :- findall(Time,(member(E,P.evidence),E.status==yes,E.origin==Origin,Time=E.time,integer(Time)),Ts),
    Ts\=[],min_list(Ts,T).
span(H,Origin,Start,End) :- H.status==supported,
    H.best.proof=[P|_],member(E,P.evidence),Origin=E.origin,Origin\==unknown,
    maplist(proof_time(Origin),H.best.proof,Times),min_list(Times,Start),max_list(Times,End),End-Start=<3600.
edge(H,J,O,S,E) :- H.asset==J.asset,transition(H.threat,J.threat),H.stage<J.stage,
    span(H,O,S,T1),span(J,O,T2,E),T1<T2,E-S=<3600.
% Recursividad con conjunto visitado, acotada además por el orden de etapas.
chain_tail(All,Current,O,First,Visited,[Step|Rest],End) :-
    member(Next,All),\+memberchk(Next.threat,Visited),edge(Current,Next,O,_,T),T-First=<3600,
    Step=Next.threat,
    ( chain_tail(All,Next,O,First,[Step|Visited],Rest,End) ; Rest=[],End=T ).
chain(All,C) :- member(H,All),member(J,All),edge(H,J,O,S,T),
    ( chain_tail(All,J,O,S,[H.threat,J.threat],Tail,E) ; Tail=[],E=T ),
    C=chain(H.asset,O,S,E,[H.threat,J.threat|Tail]).
proper_subchain(A,B) :- A\==B,A=chain(X,O,_,_,P),B=chain(X,O,_,_,Q),
    length(P,LP),length(Q,LQ),LP<LQ,append(_,R,Q),append(P,_,R).
maximal(Chains,C) :- \+ (member(B,Chains),proper_subchain(C,B)).
chain_dict(chain(A,O,S,E,P),_{asset:A,origin:O,start:S,end:E,path:P}).
correlations(All,Out) :- findall(C,chain(All,C),Raw),sort(Raw,Unique),include(maximal(Unique),Unique,Max),maplist(chain_dict,Max,Out).

% Preguntas dinámicas priorizadas por hipótesis parciales y número de coincidencias.
question_candidate(H,K-q(A,I,Q,T)) :-
    memberchk(H.status,[suspicious,conflict]),member(P,H.best.proof),memberchk(P.state,[unknown,conflict]),
    A=H.asset,T=H.threat,I=P.indicator,Q=P.question,K is -(H.risk_level*100+H.best.matched).
question_dict(_-q(A,I,Q,T),_{asset:A,indicator:I,question:Q,threat:T}).
unique_questions([],_,[]).
unique_questions([K-q(A,I,Q,T)|Xs],Seen,Out) :-
    ( memberchk(A-I,Seen) -> unique_questions(Xs,Seen,Out)
    ; question_dict(K-q(A,I,Q,T),D),Out=[D|Ds],unique_questions(Xs,[A-I|Seen],Ds) ).
questions(All,Out) :- findall(P,(member(H,All),question_candidate(H,P)),Pairs),keysort(Pairs,Sorted),unique_questions(Sorted,[],Out).
hyp_status(S,H) :- H.status==S.
analyze(Case,Report) :-
    maplist(asset_results(Case.events),Case.assets,Groups),append(Groups,All),
    include(hyp_status(supported),All,Confirmed),include(hyp_status(suspicious),All,Suspicious),
    include(hyp_status(conflict),All,Conflicts),include(hyp_status(contradicted),All,Rejected),include(hyp_status(unknown),All,Unknown),
    findall(L,(member(H,Confirmed),L=H.risk_level),Levels),max_list([0|Levels],Max),
    (risk_label(Max,Overall)->true;Overall=undetermined),
    correlations(Confirmed,Chains),questions(All,Questions),
    length(Confirmed,NC),length(Suspicious,NS),length(Conflicts,NF),length(Rejected,NR),length(Unknown,NU),
    length(Case.events,NE),length(Case.assets,NA),length(Chains,NX),
    Report=_{name:Case.name,overall_risk:Overall,counts:_{supported:NC,suspicious:NS,conflict:NF,contradicted:NR,unknown:NU,events:NE,assets:NA,chains:NX},
       hypotheses:All,chains:Chains,questions:Questions,engine:'SWI-Prolog'}.
