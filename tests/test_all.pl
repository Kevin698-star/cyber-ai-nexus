:- encoding(utf8).
:- use_module('../prolog/knowledge').
:- use_module('../prolog/engine').
:- use_module('../prolog/input').
:- use_module('../prolog/history').
:- use_module(library(http/json)).
:- use_module(library(filesex)).
:- use_module(library(debug), [assertion/1]).
:- dynamic test_root/1.
:- prolog_load_context(directory,D),file_directory_name(D,R),assertz(test_root(R)).

:- begin_tests(nexus).
get_h(R,T,H) :- member(H,R.hypotheses),H.threat==T,!.
case(E,C) :- normalize_case(_{name:demo,assets:[_{id:a,criticality:normal}],events:E},C).
event(I,S,_{asset:a,indicator:I,status:S}).
read_dataset(F,L) :- test_root(R),directory_file_path(R,F,P),setup_call_cleanup(open(P,read,S,[encoding(utf8)]),json_read_dict(S,L,[value_string_as(atom)]),close(S)).
% Buscar primero el diccionario y luego extraer su campo. No evaluar X.campo
% dentro de una meta que todavía debe instanciar X.
has_question(R, I) :- get_dict(questions, R, Questions),
    member(Q, Questions), get_dict(indicator, Q, I).
has_record(L, Id) :- member(X, L), get_dict(id, X, Id).
has_path(R, P) :- get_dict(chains, R, Chains),
    member(Ch, Chains), get_dict(path, Ch, P).
check_h(R,X) :- get_dict(hypotheses,R,Hs), get_dict(asset,X,A),
    get_dict(threat,X,T), get_dict(status,X,Expected),
    member(H,Hs),get_dict(asset,H,A),get_dict(threat,H,T),!,
    get_dict(status,H,Actual),assertion(Actual==Expected).
expected(R,E) :-
    (get_dict(hypotheses,E,Hs)->maplist(check_h(R),Hs);true),
    (get_dict(overall_risk,E,K)->get_dict(overall_risk,R,ActualRisk),assertion(ActualRisk==K);true),
    (get_dict(supported_count,E,N)->get_dict(counts,R,Counts1),get_dict(supported,Counts1,ActualN),assertion(ActualN=:=N);true),
    (get_dict(chain_count,E,M)->get_dict(counts,R,Counts2),get_dict(chains,Counts2,ActualM),assertion(ActualM=:=M);true),
    (get_dict(path,E,P)->assertion(has_path(R,P));true).
check_scenario(S) :- normalize_case(S.case,C),analyze(C,R),expected(R,S.expected).

test(catalog) :- catalog(C),assertion(C.counts.threats=:=25),assertion(C.counts.rules=:=38),assertion(C.counts.indicators=:=66),assertion(C.counts.transitions=:=17),length(C.controls,25),length(C.vulnerabilities,25),length(C.countermeasures,50).
test(rule_integrity) :- findall(Id,rule(Id,_,_),Ids),sort(Ids,U),same_length(Ids,U),forall(rule(Id,T,Req),(assertion(threat(T,_,_,_,_)),assertion(rule_note(Id,_)),length(Req,N),assertion(N>=2),forall(member(I,Req),assertion(indicator(I,_))))).
test(no_subsumed_alternatives) :- forall((rule(A,T,X),rule(B,T,Y),A\==B),(assertion(\+forall(member(I,X),memberchk(I,Y))))).
test(no_information) :- case([],C),analyze(C,R),get_h(R,brute_force,H),assertion(H.status==unknown),assertion(R.overall_risk==undetermined).
test(partial_and_followup) :- event(failed_logins,yes,E),case([E],C),analyze(C,R),get_h(R,brute_force,H),assertion(H.status==suspicious),assertion(has_question(R,same_origin)).
test(supported) :- event(failed_logins,yes,E),event(same_origin,yes,F),case([E,F],C),analyze(C,R),get_h(R,brute_force,H),assertion(H.status==supported),assertion(H.risk==high).
test(conflict) :- event(failed_logins,yes,E),event(failed_logins,no,F),case([E,F],C),analyze(C,R),get_h(R,brute_force,H),assertion(H.status==conflict).
test(negative) :- event(failed_logins,no,E),case([E],C),analyze(C,R),get_h(R,brute_force,H),assertion(H.status==contradicted).
test(low_risk) :- event(internal_remote_service,yes,E),event(missing_config_review,yes,F),case([E,F],C),analyze(C,R),assertion(R.overall_risk==low).
test(invalid_indicator,[throws(error(input(_),_))]) :- event(invented,yes,E),case([E],_).
test(invalid_status,[throws(error(input(_),_))]) :- event(failed_logins,unknown,E),case([E],_).
test(duplicate_asset,[throws(error(input(_),_))]) :- normalize_case(_{name:x,assets:[_{id:a},_{id:a}],events:[]},_).
test(suricata_alert_not_confirmation) :- parse_suricata('{"event_type":"alert","dest_ip":"192.0.2.1","src_ip":"192.0.2.2","alert":{"signature":"SSH brute force"}}',normal,C,S),assertion(S.imported=:=1),analyze(C,R),get_h(R,brute_force,H),assertion(H.status==suspicious),assertion(R.counts.supported=:=0).
test(suricata_timestamp) :- parse_suricata('{"timestamp":"2026-11-25T14:00:00-05:00","event_type":"alert","dest_ip":"192.0.2.1","src_ip":"192.0.2.2","alert":{"signature":"SSH brute force"}}',normal,C,_),C.events=[E],assertion(integer(E.time)).
test(history_roundtrip) :- tmp_file(nexus,Dir),setup_call_cleanup(make_directory_path(Dir),(case([],C),analyze(C,R),save_report(Dir,C,R,Id),history_list(Dir,L),assertion(has_record(L,Id)),history_get(Dir,Id,Record),get_dict(report,Record,SavedReport),get_dict(overall_risk,SavedReport,SavedRisk),assertion(SavedRisk==undetermined),assertion(\+history_get(Dir,'../unsafe',_))),delete_directory_and_contents(Dir)).
test(all_60_scenarios) :- read_dataset('datasets/scenarios.json',L),length(L,60),forall(member(S,L),(format('~nEscenario: ~w~n',[S.id]),check_scenario(S))).
:- end_tests(nexus).
