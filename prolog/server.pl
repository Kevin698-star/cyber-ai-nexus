:- encoding(utf8).
:- use_module(library(http/thread_httpd)).
:- use_module(library(http/http_dispatch)).
:- use_module(library(http/http_json)).
:- use_module(library(http/http_parameters)).
:- use_module(library(http/json)).
:- use_module(library(filesex)).
:- use_module(engine).
:- use_module(input).
:- use_module(history).
:- dynamic project_root/1.
:- prolog_load_context(directory,D),file_directory_name(D,P),assertz(project_root(P)).

:- http_handler(root(.),home,[method(get)]).
:- http_handler(root(api/catalog),api_catalog,[method(get)]).
:- http_handler(root(api/scenarios),api_scenarios,[method(get)]).
:- http_handler(root(api/analyze),api_analyze,[method(post)]).
:- http_handler(root(api/import),api_import,[method(post)]).
:- http_handler(root(api/history),api_history,[method(get)]).
:- http_handler(root(api/record),api_record,[method(get)]).

project_file(Rel,Path) :- project_root(R),directory_file_path(R,Rel,Path).
start(Port) :- integer(Port),between(1024,65535,Port),http_server(http_dispatch,[port(localhost:Port),workers(4)]),
    format('CYBER AI NEXUS | http://127.0.0.1:~d~n',[Port]).
main :- current_prolog_flag(argv,Args),(Args=[A|_]->atom_number(A,Port);Port=8080),start(Port),thread_get_message(stop).

home(Request) :- project_file('web/index.html',Path),http_reply_file(Path,[unsafe(true)],Request).
api_catalog(_) :- catalog(C),reply_json_dict(C).
api_scenarios(_) :- project_file('datasets/scenarios.json',P),setup_call_cleanup(open(P,read,S,[encoding(utf8)]),json_read_dict(S,L),close(S)),reply_json_dict(_{scenarios:L}).
% Un mismo origen HTTP para la web y API: no se requiere CORS.
read_body(Request,D) :- (memberchk(content_length(L),Request),L>2000000 -> throw(error(input('Solicitud demasiado grande.'),_));true),
    http_read_json_dict(Request,D,[value_string_as(atom)]), (is_dict(D)->true;throw(error(input('Se esperaba un objeto JSON.'),_))).
% Los manejadores llaman a predicados normales: no usar D.campo dentro
% del argumento de handle/1. La expansión de esa notación puede intentar
% acceder al diccionario antes de que read_body/2 lo haya instanciado.
:- meta_predicate handle(0).
handle(Goal) :-
    catch((once(Goal) -> true ; throw(error(input('Solicitud incompleta o inválida.'),_))), E, api_error(E)).
api_error(error(input(M),_)) :- !, reply_json_dict(_{error:M},[status(400)]).
api_error(E) :-
    print_message(error,E),
    reply_json_dict(_{error:'Error interno al procesar la solicitud. Revisa la consola del servidor.'},[status(500)]).

required_field(D,K,V) :-
    (get_dict(K,D,V) -> true ; format(atom(M),'Falta el campo obligatorio: ~w.',[K]), throw(error(input(M),_))).

api_analyze(Request) :- handle(analyze_request(Request)).
analyze_request(Request) :-
    read_body(Request,D),
    required_field(D,case,RawCase),
    normalize_case(RawCase,C),
    analyze(C,R),
    (get_dict(save,D,true) ->
        project_file('data/history',Dir), save_report(Dir,C,R,Id)
    ; Id=null),
    reply_json_dict(_{case:C,report:R,id:Id}).

api_import(Request) :- handle(import_request(Request)).
import_request(Request) :-
    read_body(Request,D),
    required_field(D,text,Text),
    (get_dict(criticality,D,Crit) -> true ; Crit=normal),
    parse_suricata(Text,Crit,C,Stats),
    reply_json_dict(_{case:C,stats:Stats}).

api_history(_) :- handle(history_request).
history_request :-
    project_file('data/history',Dir), history_list(Dir,L), reply_json_dict(_{records:L}).

api_record(Request) :- handle(record_request(Request)).
record_request(Request) :-
    http_parameters(Request,[id(Id,[atom])]), project_file('data/history',Dir),
    (history_get(Dir,Id,R) -> reply_json_dict(R) ; reply_json_dict(_{error:'Registro no encontrado.'},[status(404)])).
